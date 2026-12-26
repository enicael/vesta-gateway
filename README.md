# Projeto Vesta — Gateway e frontend autenticado

Gateway pequeno, em Python com biblioteca padrão, para ser o correio e o
porteiro entre a conta do dono e a Vesta. Ele não é proxy genérico, não
conhece endereços dos aparelhos da casa e só publica comandos da lista
fechada do protocolo.

Nesta primeira versão, o único comando executável é `system.status`, que é o
único implementado no firmware Etapa 2. Descoberta de aparelhos continua
sendo a Etapa 3 e não é prometida pela tela.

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
- Banco SQLite próprio, no volume da stack. Não usa o Postgres existente de
  outros projetos.

## Envelope publicado

Formato do envelope do firmware Etapa 2:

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

Os testes cobrem envelope, ida e volta simulada de `system.status`, remoção
do IP, duplicado ambíguo, unidade desconhecida/revogada, comandos fechados,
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
