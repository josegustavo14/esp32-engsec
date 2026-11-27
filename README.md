# Trabalho de Engenharia de Segurança — ESP32

Firmware em C com ESP-IDF 5.5 e PlatformIO (`espressif32@6.12.0`, placa `esp32dev`). A ESP32 cria o AP, apresenta o formulário e compartilha IPv4 pelo uplink configurado.

## Configurar e gravar

Abra esta pasta no PlatformIO. Copie `main/wifi_secrets.h.example` para `main/wifi_secrets.h` e `main/admin_secrets.h.example` para `main/admin_secrets.h`. Preencha as credenciais locais. Esses arquivos preenchidos ficam fora do Git. Confira a porta serial em `platformio.ini`.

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
| `http://100.64.0.1/admin/results` | JSON dos registros individuais com HTTP Basic, usuário `admin` |

Pela rede doméstica, substitua `100.64.0.1` pelo endereço STA mostrado no serial.

O JSON público contém `project`, `registered_ips` e `capacity`. `registered_ips` conta IPs com um envio salvo, não pessoas nem todos os envios históricos. Os registros individuais incluem e-mail, IP, navegador e horário, com máscara baseada no comprimento. O formulário envia somente o comprimento da senha, de 1 a 64 caracteres. Use uma senha exclusiva da atividade.

A NVS da partição `lab_data` armazena o último registro por IP, até 16 entradas. Um novo envio no mesmo IP substitui seus dados. Os registros sobrevivem ao reinício, mas a aprovação e a etapa pendente são reiniciadas. O horário absoluto depende do SNTP; antes da sincronização, o campo de horário vale zero e o tempo ligado serve como referência.

O DNS auxilia o portal antes da liberação e encaminha consultas depois dela. A autorização é por DNS, sem firewall completo por cliente. A notificação automática depende do sistema do aparelho. Resultados individuais usam autenticação Basic sobre HTTP. As regras de redirecionamento de sites e o painel HTML foram removidos nesta versão. Os registros NVS antigos continuam compatíveis; tabelas antigas de regras deixam de ser usadas.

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
