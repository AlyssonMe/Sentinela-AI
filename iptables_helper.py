#!/usr/bin/python3
import json
import sys

from firewall_manager import FirewallError, FirewallManager


def main():
    manager = FirewallManager()
    action, *parameters = sys.argv[1:]
    if action in ("block-ip", "unblock-ip") and len(parameters) in (1, 2):
        if len(parameters) == 1:
            parameters.append("outgoing")
    elif action in ("block-port", "unblock-port") and len(parameters) == 2:
        pass
    elif action == "save" and not parameters:
        pass
    else:
        raise FirewallError(400, "Ação de firewall inválida")
    result = manager.perform(action, *parameters)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except FirewallError as error:
        print(str(error), file=sys.stderr)
        sys.exit({400: 2, 404: 4, 409: 5}.get(error.status, 1))
