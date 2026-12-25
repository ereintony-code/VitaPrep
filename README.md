# VitaPrep

Utilidad de Android para **inspeccionar y preparar los datos de tu propia copia de PS Vita** (volcados NoNpDrm, PKG y SELF) para su uso en PC o en proyectos de recompilación.

## Qué hace

- **Analiza** una carpeta y determina si sus archivos están protegidos por las capas PFS (`SCENGPFS` / `SCEIRODB`) o SELF (`SCE\0`), o si ya están listos (`CPK `, `7F 45 4C 46`), mostrando un resumen por categoría.
- **Prepara** la copia en una carpeta aparte: revierte PFS por sectores (verificando HMAC-SHA1) y convierte los ejecutables SELF a ELF (`.elf`), leyendo la clave de 16 bytes automáticamente del `work.bin` de la copia.
- **No modifica ni elimina** los archivos originales. Todo se procesa en el dispositivo.

## Requisitos

- Android 7.0+ (API 24).
- Tu propia copia legal de un juego de PS Vita y, en su caso, su `work.bin`.

## Compilación

```bash
./gradlew assembleDebug
```

Genera `app/build/outputs/apk/debug/app-debug.apk`.

### Release firmado

Crea un keystore propio y declara su ruta y credenciales en `local.properties` (excluido del repositorio):

```properties
release.keystore=C:/ruta/a/tu-keystore.jks
release.storePassword=...
release.keyAlias=...
release.keyPassword=...
```

Luego ejecuta `./gradlew assembleRelease`. Si no configuras `local.properties`, el release se compila sin firma y puedes firmarlo después con `apksigner`. Conserva el keystore y sus contraseñas en un lugar seguro: sin ellos no podrás actualizar la app firmada.

## Aviso legal

VitaPrep es un proyecto independiente y sin fines de lucro. **No incluye** datos de juego, firmware, claves privadas ni código recompilado de ningún título. Solo opera sobre copias que el usuario ya posee, en su propio dispositivo. Las marcas y derechos pertenecen a sus respectivos propietarios.

Parte del código criptográfico deriva de implementaciones divulgadas públicamente por la comunidad de PS Vita (Vita3K / Project Nativ / psvpfstools), bajo licencia GPL-2.0 o posterior.

## Licencia

GPL-3.0. Consulta [`LICENSE`](LICENSE).
