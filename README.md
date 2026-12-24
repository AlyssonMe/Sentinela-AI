# Sentinela AI APIs

O projeto mantém dois serviços locais:

- **API Node.js 22** em `127.0.0.1:3001`: dashboard, ClamAV e inteligência de IP.
- **API FastAPI** em `127.0.0.1:3002`: regras e conexões do firewall Ubuntu via `iptables`/`ip6tables`.

A interface React encaminha `/api/iptables` para FastAPI e as demais rotas `/api` para Node.js. Mantenha os dois serviços limitados a `127.0.0.1`.

## Requisitos

- Ubuntu/Linux com Python 3.8+, `pip`, `venv`, Node.js 22.12+ e npm.
- Pacotes do sistema: `clamav` e `clamav-freshclam` para `clamscan`/`freshclam`; `iptables` e `iproute2` para `iptables`, `ip6tables` e `ss`; `whois` para consultas de registro IP no Investigador Digital.
- `curl` para as tarefas que verificam se os serviços locais já estão ativos.
- Opcional: `iptables-persistent` para salvar regras com `netfilter-persistent`.
- Opcional: `policykit-1`, `pkexec` e `sudo` para autorizar alteracoes do firewall sem executar a API como root.
- Dependencias Python listadas em [requirements.txt](./requirements.txt); dependencias React/Vite listadas em `frontend/package.json` e `frontend/package-lock.json`.

## Executar

Instale as dependências do FastAPI:

```sh
# Instale python3-venv pelo gerenciador do Ubuntu se o comando venv não estiver disponível.
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r backend/requirements.txt
```

Instale as dependências JavaScript do frontend:

```sh
npm ci --prefix frontend
```

Configure as variáveis de ambiente conforme `backend/.env.example` e inicie o backend Node.js:

```sh
cp backend/.env.example backend/.env
npm --prefix backend start
```

Inicie também a API de firewall e o frontend:

```sh
. .venv/bin/activate
python -m uvicorn firewall_api:app --app-dir backend --host 127.0.0.1 --port 3002 --env-file backend/.env
npm --prefix frontend run dev
```

O VS Code pode iniciar os três serviços pela tarefa `Sentinela AI: iniciar serviços`.

## Compilar e instalar no Linux

Em Ubuntu/Debian, instale Node.js 22.12 ou superior, npm, `dpkg-deb` e as dependências do frontend. Para gerar o pacote `.deb` e o executável AppImage:

```sh
sh packaging/build-linux.sh
```

O `.deb` será criado em `dist/sentinela-ai_0.1.0_all.deb`. O AppImage será criado em `dist/SentinelaAI-0.1.0-x86_64.AppImage`; se `appimagetool` não estiver instalado, o script o baixa do AppImageKit. Para instalar o `.deb` e seus requisitos de sistema:

```sh
sudo apt install ./dist/sentinela-ai_0.1.0_all.deb
```

Depois, abra `SentinelaAI-0.1.0-x86_64.AppImage` no ambiente gráfico ou execute `sentinela-ai` após instalar o `.deb`. O AppImage contém a aplicação, mas usa Node.js, Python/FastAPI e ferramentas de firewall do sistema; instale o `.deb` uma vez para essas dependências e o helper Polkit root-owned. Os serviços ficam limitados a `127.0.0.1`; o AppImage usa portas `33101`–`33103` para não conflitar com a instalação `.deb`.

## Endpoints

- `GET /api/v1/health` — disponibilidade do backend.
- `GET /api/v1/dashboard` — métricas locais de memória, disco, processos, conexões e resultados recentes de varredura.
- `GET /api/v1/connections` — conexões locais via `/proc`, usado como fallback se a API FastAPI do firewall estiver indisponível.
- `GET /api/v1/clamav/status` — versão e estado do mecanismo local ClamAV.
- `POST /api/v1/clamav/scan/full` — inicia uma varredura recursiva do sistema em segundo plano.
- `GET /api/v1/clamav/scan/full` — consulta estado e resultado da varredura completa.
- `POST /api/v1/clamav/scan` — recebe arquivos via `multipart/form-data` no campo `files` e os verifica localmente.
- `GET /api/v1/ip/:ip/location` — consulta sob demanda localização aproximada via IP2Location.
- `GET /api/v1/ip/:ip/whois` — executa o comando Linux `whois` para consultar o registro de um IP público.

### API ClamAV (`127.0.0.1:3001`)

- `GET /api/clamav/status` — estado e disponibilidade do mecanismo.
- `GET /api/clamav/version` — versão e quantidade de assinaturas.
- `POST /api/clamav/scan` — inicia uma varredura completa assíncrona; requer origem local no navegador.
- `GET /api/clamav/scan/result` — consulta estado, resultado e possíveis erros da varredura atual.
- `POST /api/clamav/update` — executa `freshclam --stdout` para atualizar assinaturas; requer origem local.
- `GET /api/clamav/history` — últimas 20 verificações, incluindo varreduras completas concluídas ou com falha e verificações de uploads.

As rotas `/api/v1/clamav/status`, `/api/v1/clamav/scan/full` e `/api/v1/clamav/scan` continuam disponíveis para compatibilidade com a interface existente. A última permanece a rota de upload multipart. Configure o executável de atualização com `FRESHCLAM_PATH` se não estiver no `PATH`. Atualizações podem falhar se outro processo `freshclam` estiver usando o banco ou se o usuário do backend não tiver permissão de escrita.

O botão de varredura na interface verifica recursivamente o sistema de arquivos raiz, incluindo outros sistemas de arquivos montados. Diretórios virtuais `/proc`, `/sys`, `/dev` e `/run` são excluídos. A operação pode demorar; o backend não eleva privilégios e informa como parcial se o ClamAV não conseguir ler alguns arquivos. Não execute o backend como root para contornar permissões. A rota de upload continua disponível para clientes da API, com limite de 10 arquivos e 25 MiB por arquivo, configurável com `MAX_UPLOAD_BYTES`. Resultados recentes ficam em memória e são perdidos ao reiniciar o serviço. `clamscan` deve estar instalado e com assinaturas atualizadas.

### API FastAPI do firewall (`127.0.0.1:3002`)

- `GET /api/iptables/rules` — consulta regras diretamente sem elevação; se a leitura não for permitida pelo sistema, informa indisponibilidade sem bloquear as ações.
- `GET /api/iptables/connections` — retorna conexões TCP estabelecidas e conexões UDP ativas via `ss`, com endereços/portas locais e remotos, protocolo, estado, processo, PID quando permitido pelo sistema e classificação local/externa.
- `POST /api/iptables/block-port` e `/api/iptables/unblock-port` — bloqueiam/liberam TCP ou UDP na saída global.
- `POST /api/iptables/block-ip` e `/api/iptables/unblock-ip` — bloqueiam/liberam IP na entrada ou saída.
- `POST /api/iptables/save` — grava as regras com `netfilter-persistent save` e retorna o estado consultado por `systemctl status netfilter-persistent`.

As regras são isoladas nas cadeias `SENTINELA_INPUT` e `SENTINELA_OUTPUT`; a API não limpa nem substitui regras de terceiros. Bloqueios de porta são aplicados em IPv4 e IPv6. O bloqueio global de uma porta pode interromper conexões de todos os IPs que usam esse protocolo/porta (por exemplo, TCP/443 interrompe HTTPS sobre TCP). A gravação permanente é explícita: use "Salvar configurações" após conferir as alterações; a interface também informa o estado do serviço `netfilter-persistent`.

A tabela de conexões atualiza a cada 2 segundos. Portas comuns como HTTP/80 e HTTPS/443 não são classificadas como suspeitas apenas pelo número da porta; o risco permanece "Não avaliado" sem outros indicadores.

As consultas e alterações dependem das permissões do sistema. As consultas periódicas nunca chamam `pkexec`. Se a leitura direta das regras for negada, a lista aparece como indisponível, mas as ações permanecem habilitadas quando o helper de escrita está instalado. Para habilitar alterações com autorização Polkit sem executar os servidores como root, instale o helper restrito e a política:

```sh
sh backend/install-firewall-policy.sh
```

O instalador usa `sudo -A` para solicitar autorização pelo prompt seguro do sistema. O helper instalado como root só aceita ações de alteração e parâmetros validados. Bloquear, desbloquear ou salvar regras solicita autenticação do sistema quando necessário; nenhuma atualização da interface pede credenciais. O dashboard nunca coleta nem envia senha. Sem `CAP_NET_ADMIN` ou o helper de escrita instalado, as ações ficam indisponíveis. Para persistência, instale o pacote Ubuntu `iptables-persistent`/`netfilter-persistent`; a API informa erro se `netfilter-persistent` não estiver disponível. Não exponha a API na rede e não execute os servidores como root.

## Consultas de IP

O VirusTotal abre diretamente a página do relatório do IP em uma nova aba; a aplicação não consulta a API nem precisa de uma chave VirusTotal. `IP2LOCATION_API_KEY` é opcional; sem ela, a API IP2Location usa a cota gratuita sem chave, sujeita aos limites do provedor. Nunca coloque essa chave no frontend.

Na aba Investigador Digital, a consulta principal usa o executável local `whois` (ajuste o caminho com `WHOIS_PATH` se necessário), sem API IP2Location. O comando consulta servidores WHOIS pela rede, então o endereço pesquisado é enviado ao registro responsável; somente IPs públicos válidos são aceitos. Se o comando não estiver instalado, instale-o com `sudo apt install whois`.

Na tabela de conexões, somente endereços IP públicos podem ser abertos nos serviços externos. Nada é enviado automaticamente: é preciso clicar no IP e escolher o serviço. O VirusTotal abre o relatório por IP em outra aba; a interface avisa que o endereço será enviado ao site. Não use essa opção para endereços confidenciais. As respostas do IP2Location ficam em cache apenas na memória do backend por 15 minutos.

Mantenha o backend em `127.0.0.1` — ele não usa autenticação e não deve ser exposto à rede.

## Testes

```sh
cd backend
npm test
python3 -m unittest test_firewall_manager.py
```
