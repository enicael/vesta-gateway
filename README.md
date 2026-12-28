# Projeto Vesta — Gateway e frontend autenticado

Gateway pequeno, em Python com biblioteca padrão, para ser o correio e o
porteiro entre a conta do dono e a Vesta. Ele não é proxy genérico, não
conhece endereços dos aparelhos da casa e só publica comandos da lista
fechada do protocolo.

Comandos executáveis: `system.status`, `device.discover`,
`device.presence` (Etapa 3), a primeira ação sobre aparelho da Etapa 4,
`device.wake` e `device.power.on`, abrir aplicativo pelo nome da
Etapa 5, `device.app.open`, só para o alvo fechado `fire-tv-stick`, e
tocar/parar no Chromecast da Etapa 6, `device.media`, só para o alvo
fechado `sala-de-estar`, e acordar o Xbox Series S, `device.wake` ou
`device.power.on` só para o alvo fechado `xbox-series-s` e só com a
ação `wake`. Desligar (`device.power.off`) e `firmware.update`
continuam não implementados e são recusados com erro claro, nunca
fingidos.

## O que ele faz

- Login do dono com senha guardada como hash PBKDF2, cookie de sessão
  `HttpOnly` e proteção CSRF nos POSTs.
- Registro e vínculo de unidades `vesta-xxxxxx` à conta do dono.
- Revogação do vínculo no gateway. A credencial MQTT da unidade ainda precisa
  ser removida ou trocada no broker; o gateway não finge que fez isso.
- Publicação MQTT QoS 1, sem `retain`, em `vesta/<device_id>/cmd`.
- Assinatura de `vesta/+/resp` e `vesta/+/availability`, aceitando telemetria
  somente de unidade vinculada e ativa.
- Histórico de comandos com eventos e estado final.
- `duplicate` ambíguo marcado como necessidade de conferir o estado real;
  nunca tratado como sucesso automático.
- Remoção de `wifi.ip` e campos sensíveis semelhantes antes de persistir ou
  mostrar respostas. O firmware atual envia o IP da própria Vesta em
  `system.status`; o gateway não transforma isso em mapa da casa.
- Descoberta e presença com alvos fechados (`lan`; `all`, `tomada-simulada`,
  `echo-dot`), validade de até 120 s e histórico com estado final.
- Lista de aparelhos reportados persistida por unidade só com nome, tipo,
  estado, confiança, tempo desde a última confirmação, `simulated` e
  controle local. IP, MAC, SSID e qualquer campo extra são removidos antes
  de persistir, mesmo se a resposta trouxer. Simulado nunca vira confirmado
  e Echo é sempre fechado para comando local.
- Frontend com botão "Procurar aparelhos", "Conferir presença", lista
  reportada e mapa com estados honestos: confirmado aceso, provável
  tracejado, simulado âmbar, Echo fechado rosa, nada acendendo sem report.
- Tipo certo de cada aparelho reportado (redesenho de 27/12/2026): o
  firmware não manda o tipo específico, manda categoria genérica em
  `type` (`console`, `media_player`, `smart_speaker`, `smart_plug`,
  `smart_switch`, `camera`) e o nome em `name`. O gateway classifica
  para o tipo do mapa (Xbox, PlayStation, Chromecast, Fire TV, Câmera
  Wi-Fi, tomada/interruptor, Echo) usando só categoria + nome já
  reportados, sem aceitar campo novo: `media_player` com nome amigável
  é o Chromecast (só ele troca o nome padrão na placa), `console` sem
  nome de Xbox/PlayStation continua desconhecido, sem chute. Lista
  antiga gravada com tipo perdido recupera o tipo na leitura quando o
  nome é inequívoco; nome de cômodo só se resolve na próxima procura.
  Estados e confianças reais do firmware (`standby`, `expired`,
  `closed_for_local_command`, `simulated`, `high`/`medium`/`low`/`none`)
  também são alinhados, simulado e fechado sem fingir presença.
- Cada aparelho reportado aparece com o desenho SVG próprio do tipo
  (mesmos ícones do Mapa da casa) e é clicável: abre as interações
  dele. Fire TV mostra o controle (acordar, teclas, abrir aplicativo),
  Chromecast mostra tocar/parar e Xbox mostra acordar; os demais
  mostram tipo, estado, última confirmação, confiança e controle
  local, com conferir
  presença/procurar de novo, sem inventar
  comando que a placa não executa. Echo continua fechado e simulados
  marcados. Enquanto o Fire TV não for reportado, o controle dele
  continua no cartão da unidade para a primeira autorização na TV.
- Histórico de comandos mostrando só os últimos cinco, com "Ver mais
  comandos" para expandir e "Exportar log completo" para baixar o log
  inteiro em JSON (`GET /api/devices/<id>/commands/export`, autenticado).
  A exportação passa pela mesma limpeza da leitura: nenhum endereço da
  casa sai, nem gravado à mão no banco. A lista aceita `?limit=` de 1 a
  100; o portal carrega até 100 e mostra cinco.
- Fire TV Stick (Etapa 4): botão "Acordar Fire Stick" e teclas de
  navegação (direcionais, confirmar, voltar, home) no cartão da unidade.
  As ações são as da tabela fixa do firmware, passadas de forma tipada em
  `params.action` (`wake`, `up`, `down`, `left`, `right`, `select`,
  `back`, `home`; `ok`/`confirm` normalizam para `select`). Sem alvo
  livre, sem payload livre, sem shell: corpo da API só aceita `command`,
  `target` e `action`, e alvo/ação fora da lista são recusados com 422.
  `device.power.on` é só acordar; navegação vai por `device.wake`.
  Sucesso só aparece como confirmado com `state_confirmed` da placa;
  autorização pendente na TV aparece como "aguardando autorização na TV"
  (`unverified` com `adb_authorization_required`), falta de resposta como
  "sem resposta no prazo" e duplicado ambíguo continua exigindo conferir
  o estado real, nunca virando sucesso. A resposta persistida é allowlist
  (alvo fechado, ação, `state_confirmed`, autorização pendente,
  duplicado): IP, MAC, SSID, hostname, endereço do aparelho ou campo
  extra não persistem nem aparecem, inclusive em eventos e na leitura da
  API, que re-limpa o que estiver no banco.
- Abrir aplicativo (Etapa 5): botões "Abrir Prime Video" e "Abrir
  Paramount" no cartão da unidade. O aplicativo é o da tabela fixa do
  firmware, passado de forma tipada em `params.app` como única chave
  (`prime-video` ou `paramount`; o gateway só envia o valor canônico,
  nunca nome livre, pacote ou apelido). Corpo da API só aceita
  `command`, `target`, `action` e `app`; aplicativo/alvo fora da lista
  e campo extra são recusados com 422 e nada é publicado. Echo Dot
  continua bloqueado, sem tentativa. Sucesso só aparece como confirmado
  com `app_opened` e `state_confirmed` da placa; sem isso é
  `unverified` com `app_open_not_confirmed` ("sem confirmação de
  abertura"), e duplicado ambíguo continua exigindo conferir o estado
  real. A resposta persistida é allowlist (alvo fechado, aplicativo,
  `app_opened`, `state_confirmed`, duplicado): endereço da casa ou
  campo extra não persistem nem aparecem.
- Chromecast (Etapa 6): botões "Tocar" e "Parar" no painel de
  interações do Chromecast reportado. A ação é obrigatória e tipada em
  `params.action` (`play` ou `stop`); a mídia é opcional, só acompanha
  `play` e é a da tabela fixa do firmware em `params.media`
  (`demo-video`, `demo-short` ou `demo-audio`) ou o item da biblioteca
  do dono em `params.item` (`source_kind: "owner_library"`), nenhuma
  outra chave —
  o firmware recusa chave fora do contrato, então mídia com `stop`
  também é recusada aqui. Corpo da API só aceita `command`, `target`,
  `action`, `app` e `media`; ação/mídia/alvo fora da lista e campo
  extra (URL, endereço) são recusados com 422 e nada é publicado. O
  gateway só envia o alvo canônico `sala-de-estar`; Echo Dot continua
  bloqueado, sem tentativa. Sucesso só aparece como confirmado com a
  confirmação do aparelho (`playerState` reproduzindo no `play`,
  parada confirmada no `stop`, com `state_confirmed`); sem isso é
  `unverified` ("sem confirmação de reprodução"/"sem confirmação de
  parada"), e duplicado ambíguo continua exigindo conferir o estado
  real. A resposta persistida é allowlist (alvo fechado, ação, mídia,
  estado fechado do reprodutor, `state_confirmed`, duplicado):
  endereço da casa ou campo extra não persistem nem aparecem.
- Xbox Series S: botão "Acordar Xbox" no painel de interações do Xbox
  reportado. O comando é o mesmo fechado do Fire TV (`device.wake` ou
  `device.power.on`), mas só com o alvo canônico `xbox-series-s` e só a
  ação `wake` em `params.action` — navegação continua sendo só do Fire
  TV, e alvo/ação fora da lista e campo extra são recusados com 422 e
  nada é publicado. A Vesta confere o estado primeiro: já ligado é
  sucesso imediato; dormindo, só sucesso com o Xbox confirmando que
  ligou (`state_confirmed`). Sem o Live ID local aprendido é
  `unverified` com `xbox_live_id_not_learned` e a orientação de ligar o
  Xbox uma vez e procurar aparelhos para a Vesta aprender; em Economia
  de Energia é `unverified` com `xbox_wake_not_confirmed`. Nunca vira
  sucesso sem confirmação, e duplicado ambíguo continua exigindo
  conferir o estado real. A resposta persistida é allowlist (alvo
  fechado, ação, `state_confirmed`, duplicado): IP, MAC, SSID, Live ID
  ou campo extra não persistem nem aparecem.
- API autenticada do Muse (frente 2): o Muse comanda a casa direto,
  sem navegador no meio. O vínculo nasce no portal, na seção "Vincular
  meu Muse": o dono logado gera um código curto de uso único (validade
  de 10 minutos), passa o código para o Muse dele e o Muse troca o
  código pela credencial em `POST /v1/link`. A credencial é própria
  daquela casa e daquele usuário, aparece uma única vez na troca e no
  servidor fica só o hash dela — o mesmo vale para o código. Cada
  credencial tem escopo fechado: uma casa, comandos da lista
  implementada e, opcionalmente, alvos fechados; o portal oferece
  "comandar a casa" e "só leitura". A lista de credenciais no portal
  mostra escopo e último uso, e revogar é um clique que vale na hora.
  Com a credencial em `Authorization: Bearer`, a API é:
  `GET /v1/me`, `GET /v1/homes`,
  `GET /v1/homes/<vesta-xxxxxx>/devices` (aparelhos reportados, sem
  endereço da casa),
  `POST /v1/homes/<vesta-xxxxxx>/commands` com corpo fechado
  (`command`, `target`, `action`, `app`, `media`, `idempotency_key`) e
  `GET /v1/commands/<command_id>?wait=15` esperando a confirmação da
  placa por até 20 segundos. É o mesmo envelope, a mesma validade
  abaixo do teto de 300 s e o mesmo histórico do portal — que passa a
  mostrar quem pediu ("pedido pela API"). A resposta traz o estado da
  placa e o desfecho honesto em `outcome`: `confirmed` só com sucesso
  confirmado, `unverified` quando executou sem confirmar (inclusive
  duplicado ambíguo, que continua exigindo conferir o estado real),
  `failed` com o motivo e `pending` enquanto não há estado final.
  Credencial inválida ou revogada, fora de escopo e alvo, ação,
  aplicativo, mídia ou campo fora das listas são recusados sem
  publicar nada. Repetir a chamada com a mesma `idempotency_key` na
  mesma credencial devolve o comando que já existe, nunca executa duas
  vezes. A credencial deve morar no cofre de quem vincula, nunca em
  chat ou memória de conversa.
- Descoberta da API (correção da frente 2): vincular fácil não basta se
  o Muse da pessoa não sabe onde a API mora. `GET /v1` é a apresentação
  pública e estável, sem autenticação e sem nenhum dado de casa,
  aparelho, rede ou credencial: o que a Vesta é, como vincular pelo
  código de uso único, onde a API mora (mesma origem, caminho `/v1`),
  como autenticar, as rotas, o corpo fechado de cada comando com
  alvos, ações, aplicativos e mídias das listas fechadas, o formato das
  respostas e os desfechos honestos `confirmed`, `unverified`, `failed`
  e `pending` — em JSON e, com `Accept: text/markdown`, como documento.
  O catálogo é gerado das listas fechadas do gateway, para nunca
  divergir do que ele aceita. A troca do código (`POST /v1/link`)
  devolve junto `presentation_path`, `discovery_path`, os caminhos da
  casa e `what_you_can_do`, o resumo do escopo naquela casa, para o
  Muse aprender no ato do vínculo. `GET /v1/discovery`, autenticado,
  devolve para aquela credencial a casa, os aparelhos reportados
  limpos, os comandos permitidos pelo escopo e exemplos de chamada
  prontos, sem endereço da casa; credencial revogada é recusada antes.
  No portal, ao gerar o código, aparece a instrução pronta para a
  pessoa colar no Muse dela, com o código e o caminho da
  apresentação nesta origem, com botão de copiar — ela não precisa
  explicar nada.
- Banco SQLite próprio, no volume da stack. Não usa o Postgres existente de
  outros projetos.

## Envelope publicado

Formato do envelope do firmware (Etapas 2 a 6 e acordar o Xbox). Comandos sem ação levam
`params` vazio; ação no Fire TV Stick leva só a ação tipada, por exemplo
`"command": "device.wake", "target": "fire-tv-stick",
"params": {"action": "wake"}`; abrir aplicativo leva só o aplicativo
tipado, `"command": "device.app.open", "target": "fire-tv-stick",
"params": {"app": "prime-video"}`; tocar no Chromecast leva a ação
obrigatória e a mídia opcional, `"command": "device.media",
"target": "sala-de-estar",
"params": {"action": "play", "media": "demo-video"}`; acordar o Xbox
leva só a ação `wake`, `"command": "device.wake",
"target": "xbox-series-s", "params": {"action": "wake"}`:

```json
{
  "version": 1,
  "command_id": "cmd-...",
  "vesta_id": "vesta-xxxxxx",
  "command": "system.status",
  "target": "self",
  "timeout_ms": 10000,
  "expires_at": 1798300000,
  "params": {}
}
```

O gateway usa validade padrão de 120 segundos, abaixo do teto de 300
segundos definido na correção da auditoria.

## Rodar localmente para teste

```bash
python3 tools/hash_password.py
DATABASE_PATH=/tmp/vesta-gateway.db \
VESTA_OWNER_USERNAME=dono \
VESTA_OWNER_PASSWORD_HASH='<hash gerado>' \
VESTA_SESSION_SECRET='<segredo aleatorio com pelo menos 32 caracteres>' \
VESTA_COOKIE_SECURE=false \
VESTA_MQTT_ENABLED=false \
PORT=8080 \
python3 -m app.server
```

Com MQTT desabilitado, login, vínculo e tela funcionam, mas pedir status
registra falha de broker indisponível. Isso é comportamento honesto de teste,
não simulação de sucesso.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Os testes cobrem envelope, ida e volta simulada de `system.status`,
descoberta/presença com resposta simulada e limpeza de endereço da casa,
classificação de tipo a partir das categorias genéricas do firmware,
painel de interações por aparelho, histórico em cinco com expandir e
exportação do log completo sem vazar endereço,
acordar/navegar no Fire TV Stick com alvo e ação fechados, abrir
aplicativo com tabela fechada e o limite honesto de não confirmação
pelo Fire OS, estados de integração Amazon/Google sem promessa, tocar/parar
no Chromecast com ação obrigatória, mídia da tabela fechada e da
biblioteca do dono pelo nome/slug, limite do YouTube sem receiver
registrado e confirmação de reprodução/parada, acordar o Xbox só com alvo e ação
fechados e os motivos honestos de Live ID não aprendido e de acordar
não confirmado, vínculo do Muse com código de uso único e credencial
guardada só como hash, escopo e revogação valendo na hora, comandos
fechados pela API com idempotência e desfecho honesto, migração do
banco antigo sem perder histórico, autorização
pendente honesta, remoção do IP, duplicado ambíguo, unidade
desconhecida/revogada, comandos fechados, migração do banco,
login/CSRF/vínculo por HTTP e cliente MQTT contra um broker falso local.

## Subida no servidor

A stack entra nas redes externas `vesta_net` e `infra_net` e publica a
porta `8080` do host para a porta `8080` do container. A escolha é porque
8080 está na faixa liberada do servidor (8000–9443), não colide com as
portas já usadas por broker, Portainer e proxy, e já é a porta interna do
gateway. O gateway fala com o broker em `vesta-mqtt:1883` somente pela
rede interna.

> **Aviso de segurança, sem rodeio:** publicar 8080 direto expõe o frontend
> em HTTP puro na internet. Login, senha digitada e cookie de sessão trafegam
> sem criptografia e podem ser lidos ou sequestrados por quem estiver no
> caminho da rede. Por isso esta configuração usa
> `VESTA_COOKIE_SECURE=false`: com `true`, o navegador não devolveria o
> cookie em HTTP e o login não funcionaria. Use senha forte e exclusiva.
>
> **Alternativa recomendada e registrada:** publicar pelo Nginx Proxy
> Manager com domínio e certificado HTTPS apontando para
> `vesta-gateway:8080` pela `infra_net`, remover o bloco `ports:` da stack
> e voltar `VESTA_COOKIE_SECURE` para `"true"`. Nesse caminho nenhuma porta
> nova do gateway fica exposta direto.

Nenhuma senha real fica nos arquivos. As variáveis obrigatórias são:

- `VESTA_OWNER_USERNAME`
- `VESTA_OWNER_PASSWORD_HASH`
- `VESTA_SESSION_SECRET`
- `VESTA_MQTT_PASSWORD`

## Integrações Amazon e Google (frente 3)

Só o provado entra como recurso; o resto é limite documentado em
`docs/integracoes-amazon-google.md` e refletido no portal, na apresentação
pública (`GET /v1`, campo `integrations`) e na descoberta autenticada.

- **Fire TV Stick:** acordar/navegar local provado com autorização do dono
  na tela, estado primeiro. Abrir aplicativo pode voltar `unverified`
  (`app_open_not_confirmed`) porque o Fire OS redireciona para a tela
  inicial — provado em 27/12/2026, nunca vendido como abertura confirmada.
- **Echo Dot:** fechado para comando direto. Não há API oficial para
  comandar livremente o Echo do cliente; Login with Amazon é só perfil e
  Smart Home/ACK são a Alexa comandando produto de terceiro. Skill/rotina
  é caminho estreito futuro que exige conta de desenvolvedor, certificação
  e configuração do dono — não implementado, sem imitação de aplicativo e
  sem guardar senha/cookie.
- **Chromecast:** tocar/parar mídia fechada local provado para áudio;
  item direto cadastrado na biblioteca do dono toca pedindo pelo nome,
  com sucesso só quando o Chromecast confirmar reproduzindo.
- **Google Home:** não implementado. O caminho oficial Cloud-to-cloud é o
  Google comandando endpoints da Vesta após OAuth/fulfillment, com projeto
  no Developer Console, perfil de empresa, Test Suite, política e
  certificação Works with Google Home. Home APIs/Home MCP/Matter também
  exigem conta, aprovação ou certificação CSA+Google. Primeiro passo é
  decisão do dono de abrir projeto de desenvolvimento.

## Biblioteca de mídia e YouTube

O dono cadastra no portal, seção **Biblioteca de mídia**, vídeo/música
com nome amigável e endereço HTTPS direto (MP4/WebM ou
MP3/M4A/AAC/OGG/WAV/FLAC). O Muse lista
`GET /v1/homes/<casa>/media-library` dentro do escopo `device.media` e
toca pelo nome/slug (`media: "lib:<slug>"`), nunca por URL livre; a URL
cadastrada não volta em lista, descoberta, histórico ou exportação e só
vai no envelope para a Vesta daquela casa, como `params.item` com
`source_kind: "owner_library"`, `item_id`, `title`, `media_type`,
`media_url` HTTPS pública segura, `mime_type` coerente e
`stream_type: "buffered"`. Item direto cadastrado toca; parar é
`action: "stop"` sem mídia. Sucesso só com o Chromecast confirmando
reproduzindo; sem confirmação, não verificado ou falhou.

Link do YouTube pode ficar cadastrado, mas aparece como
`requires_custom_receiver` e o play é recusado sem executar: não há
fatia oficial sem receiver Cast customizado registrado (application
ID), player incorporado e políticas/credenciais do YouTube. Nada de
baixar, extrair stream, imitar aplicativo ou guardar senha/cookie.
Detalhes, fontes e contrato do firmware em
`docs/biblioteca-midia-youtube.md`.
