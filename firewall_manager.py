import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path


CHAINS = {
    "incoming": ("INPUT", "SENTINELA_INPUT", "-s"),
    "outgoing": ("OUTPUT", "SENTINELA_OUTPUT", "-d"),
}
MAX_RULES = 100


class FirewallError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def run_command(command, args=(), timeout=5):
    return subprocess.run(
        [command, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def has_net_admin():
    try:
        with open("/proc/self/status", encoding="utf-8") as status_file:
            for line in status_file:
                if line.startswith("CapEff:"):
                    capabilities = int(line.split()[1], 16)
                    return bool(capabilities & (1 << 12))
    except (OSError, ValueError, IndexError):
        return os.geteuid() == 0
    return os.geteuid() == 0


def public_rules(rules):
    return [{key: value for key, value in rule.items() if not key.startswith("_")} for rule in rules]


class FirewallManager:
    def __init__(self, runner=run_command, commands=None):
        self.runner = runner
        self.commands = commands or {
            4: os.environ.get("IPTABLES_PATH", "iptables"),
            6: os.environ.get("IP6TABLES_PATH", "ip6tables"),
        }

    def _run(self, command, args=(), timeout=5):
        try:
            return self.runner(command, args, timeout=timeout)
        except FileNotFoundError as error:
            raise FirewallError(503, f"Comando não encontrado: {command}") from error
        except subprocess.TimeoutExpired as error:
            raise FirewallError(504, f"O comando {command} excedeu o tempo limite") from error

    def _checked(self, command, args, message):
        result = self._run(command, args)
        if result.returncode != 0:
            detail = (result.stderr or "").strip()
            status = 403 if "permission denied" in detail.lower() or "operation not permitted" in detail.lower() else 503
            raise FirewallError(status, detail or message)
        return result

    @staticmethod
    def _parse_ip(raw_address):
        if not isinstance(raw_address, str):
            raise FirewallError(400, "Informe um endereço IPv4 ou IPv6 válido")
        try:
            address = ipaddress.ip_address(raw_address)
        except ValueError as error:
            raise FirewallError(400, "Informe um endereço IPv4 ou IPv6 válido") from error
        mapped_loopback = (
            isinstance(address, ipaddress.IPv6Address)
            and address.ipv4_mapped is not None
            and address.ipv4_mapped.is_loopback
        )
        if address.is_loopback or mapped_loopback:
            raise FirewallError(400, "O endereço de loopback não pode ser bloqueado")
        return address

    @staticmethod
    def _parse_direction(direction, allow_both=False):
        allowed = {"incoming", "outgoing"}
        if allow_both:
            allowed.add("both")
        if direction not in allowed:
            raise FirewallError(400, "A direção deve ser incoming, outgoing ou both")
        return direction

    @staticmethod
    def _parse_protocol(protocol):
        if not isinstance(protocol, str) or protocol.lower() not in ("tcp", "udp"):
            raise FirewallError(400, "O protocolo deve ser TCP ou UDP")
        return protocol.lower()

    @staticmethod
    def _parse_port(port):
        if isinstance(port, str) and re.fullmatch(r"\d+", port):
            port = int(port)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise FirewallError(400, "Informe uma porta entre 1 e 65535")
        return port

    def _read_chain(self, family, direction):
        base_chain, managed_chain, _ = CHAINS[direction]
        command = self.commands[family]
        result = self._run(command, ("-S", managed_chain))
        if result.returncode != 0:
            detail = (result.stderr or "").strip()
            if "no chain/target/match" in detail.lower() or "does not exist" in detail.lower():
                return []
            status = 403 if "permission denied" in detail.lower() or "operation not permitted" in detail.lower() else 503
            raise FirewallError(status, detail or f"Não foi possível consultar a cadeia {managed_chain}")

        rules = []
        for index, line in enumerate((result.stdout or "").splitlines(), start=1):
            try:
                tokens = shlex.split(line)
            except ValueError as error:
                raise FirewallError(502, "O iptables retornou uma regra inválida") from error
            if len(tokens) < 4 or tokens[:2] != ["-A", managed_chain]:
                continue
            spec = tokens[2:]
            if "-j" not in spec or spec[spec.index("-j") + 1] != "DROP":
                continue

            selector = CHAINS[direction][2]
            if selector in spec:
                value = spec[spec.index(selector) + 1]
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    continue
                if address.version != family:
                    continue
                rules.append({
                    "type": "address",
                    "address": address.compressed,
                    "family": f"IPv{family}",
                    "direction": direction,
                    "handle": index,
                    "_command": command,
                    "_chain": managed_chain,
                    "_spec": spec,
                })
                continue

            if direction == "outgoing" and "--dport" in spec and "-p" in spec:
                protocol = spec[spec.index("-p") + 1].lower()
                if protocol not in ("tcp", "udp"):
                    continue
                try:
                    port = int(spec[spec.index("--dport") + 1])
                except (ValueError, IndexError):
                    continue
                if 1 <= port <= 65535:
                    rules.append({
                        "type": "port",
                        "family": f"IPv{family}",
                        "protocol": protocol,
                        "port": port,
                        "direction": direction,
                        "handle": index,
                        "_command": command,
                        "_chain": managed_chain,
                        "_spec": spec,
                    })
        return rules

    def list_managed_rules(self):
        rules = []
        for family in (4, 6):
            for direction in CHAINS:
                rules.extend(self._read_chain(family, direction))
        return rules

    def status(self):
        direct = has_net_admin()
        helper_available = self.has_helper()
        try:
            rules = self.list_managed_rules()
            rules_available = True
            rules_error = None
        except FirewallError as error:
            rules = []
            rules_available = False
            rules_error = str(error)

        return {
            "available": rules_available or direct or helper_available,
            "backend": "iptables",
            "enabled": bool(rules) if rules_available else None,
            "rulesCount": len(rules) if rules_available else None,
            "rulesAvailable": rules_available,
            "actionsAvailable": direct or helper_available,
            "directActionsAvailable": direct,
            "polkitAvailable": helper_available,
            "needsPolkit": helper_available and not direct,
            "rules": public_rules(rules),
            "error": None if direct or helper_available else "Ações exigem CAP_NET_ADMIN ou o helper Polkit instalado",
            "notice": (
                f"Regras não consultadas sem elevação: {rules_error}. As ações autorizadas continuam disponíveis."
                if rules_error else None
            ),
        }

    @staticmethod
    def has_helper():
        helper_path = Path(os.environ.get(
            "IPTABLES_HELPER_PATH",
            "/usr/local/libexec/sentinela-ai/iptables_helper.py",
        ))
        pkexec_available = shutil.which(os.environ.get("PKEXEC_PATH", "pkexec")) is not None
        return helper_path.is_file() and os.access(helper_path, os.X_OK) and pkexec_available

    def has_actions_available(self):
        tools_available = all(shutil.which(command) is not None for command in self.commands.values())
        return tools_available and (has_net_admin() or self.has_helper())

    def _ensure_chain(self, family, direction):
        base_chain, managed_chain, _ = CHAINS[direction]
        command = self.commands[family]
        create = self._run(command, ("-N", managed_chain))
        if create.returncode != 0 and "already exists" not in (create.stderr or "").lower():
            detail = (create.stderr or "").strip()
            raise FirewallError(403, detail or f"Não foi possível criar a cadeia {managed_chain}")

        hook = self._run(command, ("-C", base_chain, "-j", managed_chain))
        if hook.returncode != 0:
            self._checked(
                command,
                ("-I", base_chain, "1", "-j", managed_chain),
                f"Não foi possível conectar a cadeia {managed_chain}",
            )

    def _check_rule_limit(self, rules):
        if len(rules) >= MAX_RULES:
            raise FirewallError(409, f"O limite de {MAX_RULES} regras Sentinela foi atingido")

    def block_ip(self, raw_address, direction="outgoing"):
        address = self._parse_ip(raw_address)
        direction = self._parse_direction(direction)
        rules = self.list_managed_rules()
        if any(rule["type"] == "address" and rule["address"] == address.compressed
               and rule["direction"] == direction for rule in rules):
            return {
                "address": address.compressed,
                "direction": direction,
                "alreadyBlocked": True,
                "rules": public_rules(rules),
            }
        self._check_rule_limit(rules)
        self._ensure_chain(address.version, direction)
        _, chain, selector = CHAINS[direction]
        args = (
            "-A", chain, selector, address.compressed, "-j", "DROP",
        )
        self._checked(self.commands[address.version], args, "Não foi possível bloquear o endereço IP")
        return {
            "address": address.compressed,
            "direction": direction,
            "alreadyBlocked": False,
            "rules": public_rules(self.list_managed_rules()),
        }

    def unblock_ip(self, raw_address, direction="outgoing"):
        address = self._parse_ip(raw_address)
        direction = self._parse_direction(direction, allow_both=True)
        rules = self.list_managed_rules()
        matches = [
            rule for rule in rules
            if rule["type"] == "address" and rule["address"] == address.compressed
            and (direction == "both" or rule["direction"] == direction)
        ]
        if not matches:
            raise FirewallError(404, "Não existe regra Sentinela para esse endereço")
        for rule in matches:
            self._checked(
                rule["_command"],
                ("-D", rule["_chain"], *rule["_spec"]),
                "Não foi possível remover a regra de endereço",
            )
        return {
            "address": address.compressed,
            "direction": direction,
            "removed": True,
            "rules": public_rules(self.list_managed_rules()),
        }

    def block_port(self, raw_protocol, raw_port):
        protocol = self._parse_protocol(raw_protocol)
        port = self._parse_port(raw_port)
        rules = self.list_managed_rules()
        matching = [rule for rule in rules
                    if rule["type"] == "port" and rule["protocol"] == protocol and rule["port"] == port]
        covered_families = {int(rule["family"][3:]) for rule in matching}
        if covered_families == {4, 6}:
            return {
                "protocol": protocol,
                "port": port,
                "alreadyBlocked": True,
                "rules": public_rules(rules),
            }
        self._check_rule_limit(rules)
        for family in (4, 6):
            if family in covered_families:
                continue
            self._ensure_chain(family, "outgoing")
            args = ("-A", "SENTINELA_OUTPUT", "-p", protocol, "--dport", str(port), "-j", "DROP")
            self._checked(self.commands[family], args, "Não foi possível bloquear a porta")
        return {
            "protocol": protocol,
            "port": port,
            "alreadyBlocked": bool(matching),
            "rules": public_rules(self.list_managed_rules()),
        }

    def unblock_port(self, raw_protocol, raw_port):
        protocol = self._parse_protocol(raw_protocol)
        port = self._parse_port(raw_port)
        rules = [item for item in self.list_managed_rules()
                 if item["type"] == "port" and item["protocol"] == protocol and item["port"] == port]
        if not rules:
            raise FirewallError(404, "Não existe regra Sentinela para essa porta")
        for rule in rules:
            self._checked(
                rule["_command"],
                ("-D", rule["_chain"], *rule["_spec"]),
                "Não foi possível liberar a porta",
            )
        return {
            "protocol": protocol,
            "port": port,
            "removed": True,
            "rules": public_rules(self.list_managed_rules()),
        }

    def save_rules(self):
        command = os.environ.get("NETFILTER_PERSISTENT_PATH", "netfilter-persistent")
        if shutil.which(command) is None:
            raise FirewallError(503, "netfilter-persistent não está instalado")
        result = self._run(command, ("save",), timeout=30)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise FirewallError(403, detail or "Não foi possível salvar as regras")
        return {
            "saved": True,
            "message": "Configurações do firewall salvas permanentemente",
            "serviceStatus": self._persistence_service_status(),
        }

    def _persistence_service_status(self):
        command = os.environ.get("SYSTEMCTL_PATH", "systemctl")
        if shutil.which(command) is None:
            return {"available": False, "error": "systemctl não está instalado"}
        try:
            result = self._run(command, ("status", "netfilter-persistent"), timeout=15)
        except FirewallError as error:
            return {"available": False, "error": str(error)}

        status_line = next(
            (line.strip() for line in (result.stdout or "").splitlines()
             if line.strip().startswith("Active:")),
            None,
        )
        if result.returncode not in (0, 3) or status_line is None:
            detail = (result.stderr or result.stdout or "").strip()
            return {
                "available": False,
                "error": detail or "Não foi possível consultar o estado de netfilter-persistent",
            }
        return {"available": True, "status": status_line.partition(":")[2].strip()}

    def perform(self, action, *parameters):
        actions = {
            "block-ip": self.block_ip,
            "unblock-ip": self.unblock_ip,
            "block-port": self.block_port,
            "unblock-port": self.unblock_port,
            "save": self.save_rules,
        }
        operation = actions.get(action)
        if operation is None:
            raise FirewallError(400, "Ação de firewall inválida")
        return operation(*parameters)

    def perform_privileged(self, action, *parameters):
        if has_net_admin():
            return self.perform(action, *parameters)

        helper = os.environ.get("IPTABLES_HELPER_PATH", "/usr/local/libexec/sentinela-ai/iptables_helper.py")
        pkexec = os.environ.get("PKEXEC_PATH", "pkexec")
        if not Path(helper).is_file() or shutil.which(pkexec) is None:
            raise FirewallError(403, "Ação requer CAP_NET_ADMIN ou o helper Polkit instalado")
        result = self._run(pkexec, (helper, action, *(str(item) for item in parameters)), timeout=120)
        if result.returncode != 0:
            detail = (result.stderr or "").strip()
            status = {
                126: 403,
                127: 503,
                2: 400,
                4: 404,
                5: 409,
            }.get(result.returncode, 403)
            if result.returncode == 126:
                detail = "Autorização do sistema cancelada"
            raise FirewallError(status, detail or "A operação autorizada pelo sistema falhou")
        try:
            return json.loads(result.stdout)
        except (json.JSONDecodeError, TypeError) as error:
            raise FirewallError(502, "O helper do firewall retornou uma resposta inválida") from error


def read_connections():
    try:
        result_items = []
        for protocol, flag in (("TCP", "-t"), ("UDP", "-u")):
            args = ["ss", "-H", flag, "-n", "-p"]
            if protocol == "TCP":
                args.extend(("state", "established"))
            else:
                args.append("-a")
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if result.returncode != 0:
                detail = (result.stderr or "").strip()
                raise FirewallError(503, detail or "Não foi possível consultar conexões ativas")
            for line in result.stdout.splitlines():
                columns = line.split()
                if len(columns) < 5:
                    continue
                state, local_endpoint, remote_endpoint = columns[0], columns[3], columns[4]
                if protocol == "TCP" and state != "ESTAB":
                    continue
                if protocol == "UDP" and state not in ("ESTAB", "UNCONN"):
                    continue
                try:
                    local_host, local_port = _parse_endpoint(local_endpoint)
                    remote_host, remote_port = _parse_endpoint(remote_endpoint)
                    destination = ipaddress.ip_address(remote_host)
                except (ValueError, IndexError):
                    continue
                if remote_port < 1:
                    continue
                process_match = re.search(r'users:\(\("([^"]+)"(?:,pid=(\d+))?', line)
                process = process_match.group(1) if process_match else "Processo não identificado"
                pid = int(process_match.group(2)) if process_match and process_match.group(2) else None
                scope = "external" if destination.is_global else "local"
                result_items.append({
                    "process": process,
                    "pid": pid,
                    "destination": destination.compressed,
                    "ipIntelAvailable": destination.is_global,
                    "scope": scope,
                    "port": remote_port,
                    "protocol": protocol,
                    "status": "Estabelecida" if state == "ESTAB" else "Ativa",
                    "localAddress": local_host,
                    "localPort": local_port,
                    "risk": "Não avaliado",
                })
        result_items.sort(key=lambda item: item["process"])
        return {"items": result_items[:100], "total": len(result_items)}
    except FileNotFoundError as error:
        raise FirewallError(503, "O comando ss não está instalado") from error
    except subprocess.TimeoutExpired as error:
        raise FirewallError(504, "A consulta de conexões excedeu o tempo limite") from error


def _parse_endpoint(endpoint):
    host, separator, raw_port = endpoint.rpartition(":")
    if not separator:
        raise ValueError("Endpoint inválido")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    port = int(raw_port)
    if host in ("*", "0.0.0.0", "::"):
        host = "0.0.0.0" if host == "*" else host
    return host, port
