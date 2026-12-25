# Free Fire IPA — flujo de descifrado y re-firma

Estado: esperando el `.ipa`. Todavía no se analizó ni se descifró ningún binario.

## Datos confirmados (fuente: API de búsqueda de la App Store de Apple)

- Bundle id: `com.dts.freefireth`
- App: Free Fire: Winterlands, id 1300146617
- Última versión publicada: 1.135.1, tamaño 1,614,787,584 bytes, iOS mínimo 13.0

## Desconocido hasta inspeccionar el archivo

- Si el binario principal (y los frameworks, si aplica) está cifrado con FairPlay (`cryptid = 1`).
- Motor y versión de Unity, si `global-metadata.dat` está en claro o cifrado, y versión del header.
- Extensiones y frameworks embebidos, entitlements y perfil de aprovisionamiento originales.

## Flujo

Trabajar siempre sobre copias; el `.ipa` original no se modifica. Anotar la versión de cada
herramienta y el hash del original y del resultado.

1. Análisis estático (macOS, requiere `otool`, `lipo`, `plutil`, `codesign`, `security`):

   ```sh
   bash scripts/analyze_ipa.sh input/freefire.ipa reports/freefire
   ```

   Deja `reports/freefire/summary.txt` con hash, Info.plist, tabla de `cryptid` por binario y
   arquitectura, firma original y estado de `global-metadata.dat`.

2. Si está cifrado, obtener el volcado descifrado desde un dispositivo con jailbreak y
   frida-server (la app debe estar instalada), o con una alternativa offline basada en
   `mremap_encrypted` (UnFairPlay / unfaird / ipsw offline-ipa):

   ```sh
   bash scripts/dump_decrypted.sh bagbak com.dts.freefireth dumps
   # o, con un checkout de frida-ios-dump (Python 3.10+, Frida 17.x, Node para el puente ObjC):
   FRIDA_IOS_DUMP=/ruta/frida-ios-dump bash scripts/dump_decrypted.sh frida-dump com.dts.freefireth dumps
   ```

   Versiones verificadas en los README de las herramientas: bagbak 5 exige Frida 17 (Frida 16
   usa bagbak 4); frida-ios-dump usa Python 3.10+ y Frida 17.23.3.

3. Reempaquetado y re-firma (macOS). El `.ipa` descifrado contiene el `.app` extraído; pasarle
   ese `.app`. Entitlements: los originales están en `reports/freefire/entitlements.plist`.

   ```sh
   bash scripts/repackage_resign.sh dumps/Payload/Free\ Fire.app - reports/freefire/entitlements.plist out/FreeFire-resigned.ipa
   ```

   Identidad `-` (ad-hoc) sirve para TrollStore/sideload con lsign; con certificado de
   desarrollo usar el nombre exacto del certificado y un perfil que lo respalde.

4. Validación en dispositivo: firmar, instalar (TrollStore, AltStore/Sideloadly o Xcode) y
   arrancar. Mientras no se pruebe en dispositivo no se da por terminado.

## Análisis en GitHub Actions

`.github/workflows/analyze-ipa.yml` (dispatch manual con `ipa_url` y `sha256`) descarga el
`.ipa` en un runner macOS, corre `scripts/analyze_ipa.sh` y sube `reports/ipa` como artefacto.
