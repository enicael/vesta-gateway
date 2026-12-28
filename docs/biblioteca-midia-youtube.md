# Biblioteca de mídia da Vesta e limite do YouTube

Data da pesquisa: 28/12/2026.

## O que o dono faz

No portal, seção **Biblioteca de mídia**, o dono cadastra um nome
amigável e o endereço do conteúdo. Depois pede ao Muse dele pelo nome
no WhatsApp: “toca Show ao vivo na TV”. O Muse lista a biblioteca pela
API autenticada (`GET /v1/homes/<casa>/media-library`, exigindo
`device.media` no escopo) e comanda com o corpo fechado de sempre:

```json
{
  "command": "device.media",
  "target": "sala-de-estar",
  "action": "play",
  "media": "lib:show-ao-vivo",
  "idempotency_key": "pedido-unico-desta-chamada"
}
```

Também aceita o nome cadastrado em `media`; o gateway resolve para o
slug canônico antes de idempotência, histórico e envelope. Parar é
`action: "stop"` sem `media`. URL livre vinda do Muse continua
recusada: campo `url` é `unknown_field`, e `media` com endereço é
`unknown_media`. A URL cadastrada pelo dono nunca volta em lista,
descoberta, comando, histórico ou exportação; ela só sai do gateway
dentro do envelope MQTT para a Vesta daquela casa, como item tipado.

Formatos diretos aceitos no cadastro, alinhados aos contêineres que o
Google Cast documenta: vídeo MP4/WebM e áudio MP3/M4A/AAC/OGG/WAV/FLAC,
sempre HTTPS público, sem senha embutida, sem host local/privado
literal e sem porta fora do padrão. O codec dentro do contêiner ainda
decide no aparelho: sucesso só existe com o Chromecast confirmando
`PLAYING`; `BUFFERING` não é sucesso, e `LOAD_FAILED` é
`unverified/cast_load_failed`, nunca sucesso inventado.

Fonte de formatos e receiver padrão:
<https://developers.google.com/cast/docs/media> e
<https://developers.google.com/cast/docs/registration>. A segunda diz
que o Default Media Receiver não exige registro, mas Styled/Custom
Receiver precisam ser registrados para receber application ID, e o
aparelho de teste precisa ser registrado antes de publicar.

## YouTube: limite provado, sem atalho

Não há fatia oficial sem registro para a Vesta tocar um vídeo do
YouTube no Chromecast:

- O Default Media Receiver toca mídia direta (contentId/contentType);
  ele não é o player do YouTube e não transforma página ou `video_id`
  do YouTube em reprodução.
- Baixar o vídeo, extrair stream ou imitar aplicativo/cliente do
  YouTube não é caminho: viola os termos e não foi implementado.
- O caminho oficial é um **receiver Cast customizado** hospedado em
  HTTPS, com o player incorporado do YouTube, registrado no Google
  Cast SDK Developer Console para receber application ID; antes de
  publicar, o Chromecast de teste também é registrado. A Vesta, como
  sender, passaria a lançar esse application ID e mandar só o
  `video_id` por namespace próprio; o receiver tocaria pelo player
  incorporado.
- O player incorporado tem políticas próprias: identidade do cliente
  via Referer, regras de autoplay/reprodução programada e checagem do
  status Made for Kids de cada vídeo via YouTube Data API, o que exige
  credenciais de API. Fontes:
  <https://developers.google.com/youtube/player_parameters>,
  <https://developers.google.com/youtube/terms/required-minimum-functionality>
  e <https://developers.google.com/youtube/terms/developer-policies>.

Por isso, link do YouTube pode ficar cadastrado na biblioteca, mas
aparece como `requires_custom_receiver`, `playable: false`, e o play é
recusado com `youtube_requires_custom_receiver` sem publicar nada.
Nenhuma senha ou cookie do dono é pedido ou guardado.

Primeiro passo, se o dono decidir: criar o projeto/receiver no Cast
Developer Console na conta dele, hospedar o receiver em HTTPS,
registrar o Chromecast de teste, obter application ID e credenciais
da YouTube Data API para as checagens exigidas; só então firmware
lança o receiver customizado e a prova é feita na casa.

## Contrato para o firmware (Antigravity)

O firmware atual (0.6.0-stage6) só aceita a tabela fixa
`demo-video/demo-short/demo-audio` e recusa chave fora do contrato.
Para a biblioteca tocar de verdade, o firmware precisa aceitar, além
disso, `params.media = "lib:<slug>"` acompanhado de
`params.media_item` tipado, resolvido pelo gateway a partir do
cadastro do dono:

```json
{
  "action": "play",
  "media": "lib:show-ao-vivo",
  "media_item": {
    "id": "show-ao-vivo",
    "title": "Show ao vivo",
    "kind": "video",
    "content_url": "https://exemplo.invalid/show.mp4",
    "content_type": "video/mp4"
  }
}
```

Regras para o firmware, sem abrir URL livre do Muse:

1. Só aceitar `media_item` quando `media` for `lib:<id>` e os dois
   ids coincidirem; qualquer chave extra continua recusada.
2. Validar de novo na placa: `kind` em `video|audio`, `content_type`
   da allowlist Cast, `content_url` HTTPS, sem credencial embutida,
   tamanho limitado, título limitado e escapado em JSON com cJSON
   (nunca `snprintf` com string do dono sem escape).
3. Estado primeiro: descobrir/confirmar o Chromecast e o estado do
   receiver antes do LOAD; já tocando outro conteúdo, o LOAD substitui
   só porque o dono pediu play.
4. LOAD no Default Media Receiver com `contentId`, `contentType`,
   `streamType: BUFFERED` e metadata com título. Sucesso só com
   `MEDIA_STATUS` e `playerState: PLAYING` dentro do prazo.
   `BUFFERING` continua esperando até o prazo e depois é
   `unverified`, não sucesso.
5. `LOAD_FAILED`/`INVALID_REQUEST` viram `unverified` com motivo
   fechado `cast_load_failed`, registrando no log local só o tipo do
   erro do Cast, sem URL. Stop continua confirmando parada pelo
   estado do receiver.
6. Demo continua igual. YouTube não entra no firmware nesta etapa:
   sem receiver customizado registrado, item YouTube nem chega à placa.

### Sobre o `load_failed` do vídeo de demonstração

Em 27/12/2026 o áudio de demonstração tocou e parou confirmados; o
vídeo de demonstração retornou `unverified/load_failed` mesmo com a
TV mostrando reprodução rápida/sem som no relato de campo. No código
publicado, o LOAD é padrão (MP4 público, `video/mp4`, BUFFERED,
metadata genérica) e o firmware transforma qualquer
`LOAD_FAILED`/`INVALID_REQUEST` em `load_failed`, sem guardar o
detalhe do erro do receiver. Com essa evidência, não dá para afirmar
que a causa estava no nosso lado nem corrigi-la no gateway; a
correção honesta é o item 5 acima: capturar o tipo de erro fechado no
firmware novo e reprovar/provar na casa com vídeo direto da
biblioteca. Até lá, vídeo continua não confirmado.
