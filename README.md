# Trabalho de Engenharia de Segurança — ESP32

Firmware em C com ESP-IDF 5.5 e PlatformIO (`espressif32@6.12.0`, placa `esp32dev`). A ESP32 cria o AP, apresenta o formulário e compartilha IPv4 pelo uplink configurado.

## Configurar e gravar

Abra esta pasta no PlatformIO. Copie `main/wifi_secrets.h.example` para `main/wifi_secrets.h` e `main/wifi_token.h.example` para `main/wifi_token.h`. Preencha as credenciais locais. Esses arquivos preenchidos ficam fora do Git. Use `pio device list` para identificar a porta USB da placa.

```sh
pio run
pio run -t upload
pio device monitor -b 115200
```

## Acesso e resultados

| Caminho no AP | Conteúdo |
| --- | --- |
| `http://100.64.0.1/` | Formulário acadêmico |
| `http://100.64.0.1/access` | Confirmação para liberar a sessão |
| `http://100.64.0.1/results` | JSON público agregado |
| `http://100.64.0.1/admin/results` | JSON dos registros individuais com o token geral |

Pela rede doméstica, substitua `100.64.0.1` pelo endereço STA mostrado no serial.

O JSON público contém `project`, `registered_ips` e `capacity`. `registered_ips` conta IPs com um envio salvo, não pessoas nem todos os envios históricos. Os registros individuais incluem e-mail, IP, navegador e horário, com máscara baseada no comprimento. O formulário envia somente o comprimento da senha, de 1 a 64 caracteres. Use uma senha exclusiva da atividade.

A NVS da partição `lab_data` armazena o último registro por IP, até 16 entradas. Um novo envio no mesmo IP substitui seus dados. Os registros sobrevivem ao reinício, mas a aprovação e a etapa pendente são reiniciadas. O horário absoluto depende do SNTP; antes da sincronização, o campo de horário vale zero e o tempo ligado serve como referência.

O DNS auxilia o portal antes da liberação e encaminha consultas depois dela. A autorização é por DNS, sem firewall completo por cliente. A notificação automática depende do sistema do aparelho. Resultados individuais exigem o token geral Bearer. O registro de consultas DNS após o login está disponível em `/admin/navigation`. As regras de redirecionamento de sites e o painel HTML foram removidos. Os registros NVS antigos continuam compatíveis; tabelas antigas de regras deixam de ser usadas.

## Fontes

| Arquivo | Responsabilidade |
| --- | --- |
| `main/main.c` | Wi-Fi AP+STA, DHCP, NAT e SNTP |
| `main/dns_proxy.c` | DNS do portal e encaminhamento externo |
| `main/access_control.c` | Registro em NVS e estado da sessão por IP |
| `main/portal_http.c` | Formulário, liberação e respostas JSON |
| `main/portal_pages.h` | Duas páginas simples embutidas no firmware |
| `main/portal_config.h` | Endereço do AP e URL do portal |
| `platformio.ini`, `sdkconfig.defaults`, `partitions.csv` | Compilação e mapa da flash |

A compilação verifica o firmware. Persistência e conectividade precisam ser conferidas na placa após a gravação. O relatório local `.tex` permanece ignorado pelo Git.

## Rede de origem e autenticação

O Wi-Fi de origem fica fixo nas macros `UPLINK_SSID` e `UPLINK_PASSWORD` de `main/wifi_secrets.h`. Alterar essas macros exige recompilar e gravar. Configurações antigas de Wi-Fi salvas na NVS deixam de ser consultadas.

O token geral permanece fixo em `main/wifi_token.h`, ignorado pelo Git. Em uma cópia nova, crie esse arquivo a partir de `main/wifi_token.h.example`. As rotas administrativas exigem o cabeçalho `Authorization: Bearer SEU_TOKEN`.

```sh
curl http://100.64.0.1/admin/results -H "Authorization: Bearer SEU_TOKEN"
```

Use curl ou outro cliente HTTP que permita enviar cabeçalhos. `/results` fornece a contagem pública agregada. As configurações de rede são definidas exclusivamente no firmware.

## Videoaula

[Portal cativo com ESP32 — videoaula de 20 minutos](https://youtu.be/qNI9NmQADrg).

## Consultas DNS por IP e cadastro

Após a aprovação, as consultas que chegam ao DNS da ESP32 são registradas com IP, domínio, e-mail do cadastro observado no início do processamento da consulta, horário, tempo ligado, tipo DNS e código de resposta. `query_type=1` é A e `28` é AAAA. `response_code=0` é uma resposta DNS sem erro, `3` indica NXDOMAIN e `-1` indica falha no encaminhamento. Uma resposta sem erro não comprova que uma página foi aberta.

```sh
curl http://100.64.0.1/admin/navigation \
  -H "Authorization: Bearer SEU_TOKEN"
curl 'http://100.64.0.1/admin/navigation?ip=100.64.0.2' \
  -H "Authorization: Bearer SEU_TOKEN"
```

São mantidas as últimas 64 consultas no total, em buffer circular. A gravação em NVS ocorre em lotes a cada 10 segundos e é tentada novamente em caso de falha. Consultar `/admin/navigation` também solicita a gravação dos eventos pendentes antes de devolver o JSON. Se houver falha na gravação, retorna 503. A interrupção de energia antes da gravação pode perder o lote recente. A capacidade é compartilhada entre os IPs.

O registro contém nomes consultados, incluindo tráfego de aplicativos em segundo plano. Cache, DoH/DoT e DNS alternativo podem impedir a observação. Caminhos, conteúdo HTTPS e todas as visitas realizadas não podem ser deduzidos dessa lista. O e-mail representa o cadastro associado à sessão por IP naquele momento. Registros anteriores do formulário são preservados. Consultas anteriores à instalação desta extensão não podem ser recuperadas.
