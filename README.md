# digi-aginet-credentials

Script en Python para sacar las credenciales de tu propio router TP-Link Aginet de DIGI (**Admin**, **PPPoE** y **SIP/VoIP**) en local y en memoria, sin guardar backups en disco ni ejecutar JavaScript del router.

Basado en el proyecto original [vvalencian/XGB430vProDigiDecrypt](https://github.com/vvalencian/XGB430vProDigiDecrypt) y ampliado para soportar el hardware y firmware más reciente (**XB232v Pro** con sesión AES-128-GCM).

## Qué hace (y qué no hace)

- Conecta directo a la IP numérica del router (HTTPS con fallback a TLS legacy y HTTP). Sin proxies, sin DNS y bloqueando redirecciones o referencias fuera de la IP indicada.
- Autodetecta si el firmware usa **AES-128-CBC** o **AES-128-GCM** inspeccionando los scripts de login antes de mandar ninguna credencial.
- Autentica por `/cgi_gdpr?9`, resuelve la ruta dinámica del backup (`_backupcfg.bin` / `conf.bin`), lo descarga en RAM, lo descifra y saca solo los bloques de credenciales (Admin, PPPoE y SIP).
- Permite desplazar una sesión web huérfana inactiva (`isLogined=1, isBusy=0`) con `--force`.
- Cierra la sesión al terminar (`/cgi/logout`), incluso si falla algo a mitad.
- **No** instala paquetes solo, **no** ejecuta JS del router y **no** vuelca el XML ni el `.bin` a disco.

## Cambios respecto al proyecto original

Sobre la base de [vvalencian/XGB430vProDigiDecrypt](https://github.com/vvalencian/XGB430vProDigiDecrypt), esta versión añade:

- **Soporte AES-128-GCM** en la sesión `/cgi_gdpr?9` (autodetección CBC vs. GCM, clave de 16 B e IV de 12 B en Base64 dentro de la firma RSA-512, subida con campo `tag=` y descifrado de respuestas de bajada con `base64(ciphertext) + base64(tag)` concatenados sin separador).
- **ProductID del XB232v Pro** (`502691585` / `0x1df67701`) incluido en `KNOWN_PRODUCT_IDS` para descifrado offline con `--file`.
- **Flag `--force`** para desplazar sesiones colgadas inactivas (`isLogined=1`, `isBusy=0`) sin tocar el navegador, abortando siempre si `isBusy=1`.
- **Trazas `--debug` ampliadas** en el descifrado de sesión (sin imprimir secretos).

## Modelos probados

| Modelo | Cifrado sesión web | ProductID conocido | Estado |
|---|---|---|---|
| TP-Link Aginet **XGB430v Pro** | RSA-512 + AES-128-CBC | `1083710977` (`0x40980001`) | Soportado |
| TP-Link Aginet **XB232v Pro** | RSA-512 + AES-128-GCM | `502691585` (`0x1df67701`) | Soportado y validado en vivo |

Otros TP-Link Aginet con la misma base (`/cgi_gdpr`, backup DES + MD5 + LZSS) deberían funcionar también: el script intenta descubrir `X_TP_ProductID` automáticamente vía `DEV2_DEV_INFO` o variables JS, y si no lo encuentra puedes pasarlo a mano con `--product-id`.

## Requisitos

- **Python 3.9+**
- Una biblioteca criptográfica local (cualquiera de estas):
  - `cryptography` (recomendada)
  - `pycryptodomex`
  - `pycryptodome`

Instalación rápida:

```bash
python3 -m pip install -r requirements.txt
```

## Uso

Ejecución normal (te pedirá IP del router, usuario y contraseña del panel web):

```bash
python3 digi_aginet_credentials.py
```

Si te dice que hay otra sesión abierta (`isLogined=1` pero el router no está ocupado, típico cuando cerraste la pestaña del navegador sin darle a Logout):

```bash
python3 digi_aginet_credentials.py --force
```

Con trazas de diagnóstico (no imprime contraseñas ni el XML):

```bash
python3 digi_aginet_credentials.py --debug --force
```

Descifrar un backup `.bin` que ya tengas en local, sin tocar el router:

```bash
python3 digi_aginet_credentials.py --file backup.bin
# Si es un modelo cuyo ProductID no está en KNOWN_PRODUCT_IDS:
python3 digi_aginet_credentials.py --file backup.bin --product-id 0x1df67701
```

### Flags disponibles

| Opción | Descripción |
|---|---|
| `--force` | Desplaza una sesión web huérfana si `/cgi/getBusy` devuelve `isLogined=1` y `isBusy=0`. Si `isBusy=1` aborta siempre. |
| `--debug` | Saca trazas no sensibles por `stderr` (protocolo detectado, `DEV2_DEV_INFO`, `ProductID`, ruta del backup). |
| `--file <ruta>` | Modo offline: descifra un backup `.bin` local en lugar de conectarse al router. |
| `--product-id <valor>` | Fuerza un `ProductID` de 32 bits (decimal o hex `0x...`) para derivar la clave DES del backup. |

### Ejemplo de salida

```text
Admin user: admin
Admin password: ********

PPPoE user: 012345678@digi
PPPoE password: ********

SIP user: (no disponible)
SIP password: (no disponible)
```

## Cómo funciona por debajo

1. **Detección del protocolo:** descarga `/` y los scripts de login (`/js/gdprProxy.js`, `/js/tpEncrypt.js`, `/js/encrypt.js`) solo como texto (sin ejecutarlos) para validar el flujo y elegir **CBC** o **GCM**.
2. **Sesión GDPR (`/cgi_gdpr?9`):**
   - Pide `nn`, `ee` y `seq` a `/cgi/getGDPRParm`.
   - En **CBC**: clave y IV de 16 dígitos ASCII, AES-128-CBC + PKCS#7, POST con `sign=` y `data=`.
   - En **GCM** (XB232v Pro): clave de 16 bytes e IV de 12 bytes aleatorios enviados en Base64 (`24` y `16` chars) dentro de la firma RSA-512 sin padding (`key=...&iv=...&h=MD5(user+pwd)&s=seq+len(data)`). La subida va en `sign=`, `data=` y `tag=` separados. En bajada el router devuelve `base64(ciphertext)` y `base64(tag)` concatenados sin separador, así que el parser reconstruye los segmentos antes de verificar el tag GCM de 16 bytes.
3. **Descarga y descifrado del backup:**
   - Consulta `DEV2_DEV_INFO` (y `signStatus` si aplica) para montar la ruta dinámica del backup y leer `X_TP_ProductID`.
   - Deriva la clave DES haciendo XOR de la clave base (`748da50bf93e2dcf`) con el `ProductID` en hex ASCII, valida el MD5 de cabecera, descomprime LZSS y parsea el dialecto XML `val=...` de TP-Link.

## Troubleshooting rápido

- **`Hay otra sesión abierta (isLogined=1)`**: cierra sesión desde la web del router o lanza el script con `--force`.
- **`MD5 incorrecto: clave/ProductID no compatible`**: el firmware usa un `ProductID` no listado o ha cambiado el cifrado del backup (por ejemplo a AES). Lanza con `--debug` para ver el `X_TP_ProductID` y la cabecera del `.bin`.
- **`Firmware de login no compatible`**: TP-Link ha cambiado el protocolo web en esa versión de firmware. Con `--debug` te dirá exactamente qué check ha fallado.
- **Ojo antes de hacer `git push` si forkeas el repo**: el `.gitignore` ya bloquea `*.bin`, `*.xml` y `*.bak`, pero revisa siempre `git status` para no subir por error un backup con tus claves reales.

## Fuentes, créditos y dependencias

- **Proyecto original / base del script:**
  - [vvalencian/XGB430vProDigiDecrypt](https://github.com/vvalencian/XGB430vProDigiDecrypt) por **[@vvalencian](https://github.com/vvalencian)** — implementación original para el TP-Link Aginet XGB430v Pro (sesión GDPR AES-CBC, extracción de credenciales y descifrado del backup DES + MD5 + LZSS).
- **Bibliotecas criptográficas (instaladas por el usuario, no empaquetadas aquí):**
  - [PyCA `cryptography`](https://github.com/pyca/cryptography) — licencia dual Apache-2.0 / BSD-3-Clause.
  - [`pycryptodome` / `pycryptodomex`](https://github.com/Legrandin/pycryptodome) — licencia BSD-2-Clause / Public Domain (backend alternativo).
- **Estándares y vectores de autocomprobación:**
  - NIST SP 800-38D (vector de autocomprobación AES-128-GCM en `check_requirements()`).

## Aviso legal

Herramienta pensada únicamente para leer las credenciales de **tu propio router** (por ejemplo, para sustituirlo por un router neutro propio con DIGI). No la uses en equipos que no sean tuyos o sin autorización.

## Licencia

Ver el archivo [`LICENSE`](LICENSE). Este proyecto mantiene la atribución al repositorio original [vvalencian/XGB430vProDigiDecrypt](https://github.com/vvalencian/XGB430vProDigiDecrypt).
