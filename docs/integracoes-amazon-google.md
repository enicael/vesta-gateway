# Frente 3 — Amazon e Google Home: provado, limite e decisão

Data: 28/12/2026. Regras aplicadas: nenhuma imitação de aplicativo
Amazon/Google, nenhuma senha ou cookie de cliente guardado, nenhum comando
prometido antes de prova e política, sucesso só com confirmação.

## Fire TV Stick — local provado, aplicativo com limite provado

Provado na casa em 27/12/2026 (Etapas 4–5): estado primeiro, acordar a TV
via HDMI-CEC e navegar com teclas fechadas pelo caminho local, com
autorização do dono na tela. Nenhuma conta/senha Amazon envolvida.

Limite provado: abrir Prime Video/Paramount (`device.app.open`) teve o
lançamento aceito, mas o Fire OS redirecionou para a tela inicial e o
aplicativo não foi confirmado em primeiro plano nas rodadas de 27/12/2026.
Resultado honesto mantido: `unverified` / `app_open_not_confirmed`. O portal
e a descoberta da API dizem isso; ninguém deve prometer abertura confirmada.
Se um dia houver integração oficial Amazon que mude isso, ela entra como
etapa nova, com prova nova.

## Echo Dot — sem caminho oficial direto; alternativa honesta

Não existe API oficial para terceiro comandar livremente o Echo do cliente
(fala livre, mídia, volume, rotina existente). Login with Amazon entrega só
perfil (`profile`, `profile:user_id`, `postal_code`). Smart Home add-on e
Alexa Connect Kit são a direção invertida: a Alexa comanda o produto de
terceiro certificado. Caminhos estreitos existem — skill customizada
invocada/rotina criada pelo dono, eventos proativos em esquemas
pré-definidos — mas exigem conta Amazon Developer, certificação da skill
em pt-BR e configuração do dono, sem recibo forte por aparelho. Não estão
implementados e não são prometidos.

Alternativa honesta do produto hoje: Echo aparece só como presença
conhecida/fechado; a voz da casa continua sendo o Muse pelo celular.
Decisão do dono para avançar: autorizar protótipo de skill/rotina só em
desenvolvimento (conta dele), medindo fricção e ausência de recibo antes de
qualquer promessa — ou manter fechado.

Fontes (pesquisa de 26/12/2026): Login with Amazon Customer Profile/FAQ;
Alexa Smart Home Discovery; Proactive Events API; Fire TV ADB
(`developer.amazon.com/docs/fire-tv/connecting-adb-to-device`).

## Chromecast — fatia Google já provada localmente

Google Cast local (Etapa 6): tocar áudio de demonstração e parar
confirmados pelo aparelho em 27/12/2026; vídeo retornou
`unverified/load_failed`. Só mídias da lista fechada, sem URL livre, sem
conta Google guardada.

## Google Home — caminho oficial, exigências e primeiro passo

O caminho oficial para a Vesta aparecer no Google Home é Cloud-to-cloud, e
também é invertido: o Google comanda endpoints declarados pela Vesta após
vínculo de conta OAuth do dono e fulfillment HTTPS do fabricante
(intents SYNC/QUERY/EXECUTE). Publicar exige: projeto no Google Home
Developer Console, perfil de empresa completo/verificado, integração
Cloud-to-cloud com OAuth server e fulfillment URL, Google Home Test Suite,
revisão de política e certificação Works with Google Home (WWGH); a
certificação é de hardware comercial, com conta de teste e materiais.

Outras rotas oficiais, nenhuma implementável agora sem conta/decisão:
Home APIs no Android (app próprio, OAuth, hub compatível, SDK em beta);
Home MCP em acesso antecipado (assinatura Google Home Premium Advanced,
projeto Google Cloud, aprovação e OAuth — pensado para agentes, não é API
livre do produto); Matter (certificação CSA + Google, VID/PID, DCL).

Primeiro passo prático, se o dono aprovar: criar projeto de desenvolvimento
no Google Home Developer Console na conta dele e prototipar fulfillment
Cloud-to-cloud expondo só um endpoint fechado da Vesta (ex.: cena/estado),
testando na casa dele sem publicar. Sem essa decisão/conta, nada é
implementado nem prometido — é o estado atual, refletido no portal e na
descoberta (`google-home: not_implemented_requires_account_and_certification`).

Fontes oficiais consultadas em 28/12/2026:
- https://developers.home.google.com/cloud-to-cloud/integration/create
- https://developers.home.google.com/cloud-to-cloud/certification/submit
- https://developers.home.google.com/certification
- https://developers.home.google.com/matter/certification
- https://developers.home.google.com/apis/android/sdk
- https://developers.home.google.com/mcp/home
