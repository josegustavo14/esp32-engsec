# ESP32 Router

Firmware ESP-IDF para ESP32-WROOM-32. Abra esta pasta no PlatformIO e conecte a placa por um cabo USB de dados.

Antes de compilar, configure os arquivos locais ignorados pelo Git:

- `main/wifi_secrets.h` com as macros `UPLINK_SSID` e `UPLINK_PASSWORD`.
- `main/admin_secrets.h` com a macro `ADMIN_PASSWORD`.

Cada macro deve conter uma string C entre aspas. No computador original, esses arquivos já estão configurados.

Use `pio device list` para conferir a porta. Se ela tiver mudado, ajuste `upload_port` e `monitor_port` no `platformio.ini`.

```sh
pio run
pio run -t upload
pio device monitor -b 115200
```

O primeiro comando compila, o segundo grava e o terceiro abre o monitor serial. Na rede da ESP32, o portal abre em `http://100.64.0.1/` e o painel em `http://100.64.0.1/admin`. Use dados fictícios na demonstração.
