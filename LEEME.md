# Mi Biblioteca 📚🎬

App para el celular (PWA) para registrar libros, películas, series, documentales y cualquier otro tipo que agregues.

## Qué incluye

- **Inicio de sesión** con contraseña o PIN (se guarda cifrada con hash, solo en el teléfono).
- **Desbloqueo con huella, rostro, PIN, patrón o contraseña del teléfono** (como las apps del banco). Se activa en *Ajustes → Seguridad*. La contraseña de la app siempre funciona como alternativa.
- **Bloqueo automático configurable**: por inactividad (1 min a 1 h, o nunca) y al salir de la app (inmediato, 15 s, 30 s, 1 min, 5 min, 15 min o solo al cerrarla).
- **19 temas**: claros (Rosa, Café y flores, Clásico, Bosque, Lavanda, Océano, Cereza, Durazno, Girasol, Menta, Arena, Algodón de azúcar, Retro) y oscuros (Noche, Medianoche, Vino, Chocolate, Bosque de noche, Grafito).
- **Tipos configurables**: Libro, Película, Serie y Documental vienen listos, y puedes crear otros (anime, manga, podcast…). En cada tipo eliges qué campos usar, cómo se llaman y en qué orden:
  géneros/trama, reparto/personajes, duración y dónde te quedaste, páginas, capítulos/episodios, fechas, lista de fechas de visualización, temas con íconos (❤️ 😊 💧 🌶️), observaciones, opinión, frase favorita, ¿lo recomiendo?, ¿lloré?… y campos propios (texto, número, fecha, opciones, sí/no).
- **Capítulos/episodios** por temporada: cuánto dura cada uno, si lo viste completo o en qué minuto te quedaste, y la fecha en que lo viste. El progreso y el estado (Viendo / Terminado) se actualizan solos.
- **Galería de portadas** (como las plantillas de "mis lecturas"): toca una portada para ver la ficha completa.
- **Orden configurable por tipo**: por fecha de terminado, título, calificación, estado, progreso o cualquier campo; ascendente o descendente; y agrupar por año, estado, género, calificación, etc.
- **Búsqueda** por título, autor, género, actor…
- **Funciona sin internet** y se adapta al tamaño del celular.

## Sincronización

- **Local**: todo se guarda automáticamente en el teléfono (IndexedDB).
- **Por correo**: en *Ajustes → Enviar respaldo por correo* se genera un archivo con todo (incluidas las imágenes) y se abre el menú de compartir para mandarlo a tu Gmail/Outlook.
  En otro teléfono (o después de reinstalar), *Ajustes → Importar / sincronizar* con ese archivo: **combina** los datos y conserva la versión más reciente de cada ítem (los borrados también se sincronizan).
- **Copia programada** (*Ajustes → Copia de seguridad programada*): eliges los días, la hora y el destino.
  - **Local automática**: en la APK se guarda sola en `Documentos/MiBiblioteca` del teléfono (conserva las últimas 3 a 15) y además dentro de la app; en la web, dentro de la app. Se pueden restaurar desde *Ajustes → Copias guardadas en la app*.
  - **Drive / correo**: a la hora programada aparece el aviso (en la APK, también una notificación con la app cerrada) y con un toque eliges Drive o Gmail.
  - Android no deja que una app se ejecute sola estando cerrada: si a esa hora la app está cerrada, la copia local se hace en cuanto la abres o tocas la notificación. El envío a Drive siempre pide un toque, porque la app no tiene acceso a tu cuenta de Google.
- La app te recuerda hacer un respaldo si pasan más de 14 días.

> Si olvidas la contraseña no se puede recuperar: se borran los datos del teléfono y se restaura el último respaldo del correo.

## Opción A: enlace público (PWA)

La app está publicada en **https://carmenresquin.github.io/mi-biblioteca/**

- Quien tenga el enlace puede abrir la app **vacía**: tus datos nunca se suben, quedan solo en tu teléfono y cada persona tendría que crear su propio acceso.
- El código está en el repositorio público https://github.com/CarmenResquin/mi-biblioteca (no contiene datos personales ni las imágenes de referencia).

**Instalar en Android:** abre el enlace en Chrome → menú ⋮ → *Instalar app* (o *Agregar a pantalla principal*).

**Publicar cambios** (después de modificar algo en `app/`), en la terminal de VS Code:

```powershell
git add -A
git commit -m "Describe el cambio"
git push
```

GitHub vuelve a publicar solo en ~1 minuto. En el teléfono la app toma la versión nueva la próxima vez que la abras con internet.

## Opción B: APK para Android (100 % privada)

En la terminal de VS Code, dentro de la carpeta `ReadingJournal`:

```powershell
powershell -ExecutionPolicy Bypass -File .\generar-apk.ps1
```

Esto deja el archivo **`MiBiblioteca.apk`** en esta carpeta. Para instalarlo:

1. Pásalo al celular (cable USB, Google Drive, o envíatelo por correo/WhatsApp).
2. Ábrelo desde el celular. Android pedirá permitir *Instalar apps desconocidas* para esa app (Archivos, Drive, etc.): acéptalo.
3. Toca *Instalar*. Si Play Protect avisa que es una app desconocida, elige *Instalar de todas formas* (es tu app; no está en la Play Store).

**Para actualizar:** vuelve a ejecutar el script e instala la nueva APK encima; tus datos se conservan.
⚠️ Si **desinstalas** la app, se borran sus datos: haz un respaldo antes.

Notas técnicas del script: usa el Java 21 instalado (`C:\Program Files\Java\jdk-21`) y los certificados de Windows, porque Avast inspecciona las conexiones seguras y Java no confía en su certificado por defecto.

> La APK y el enlace web son apps separadas: cada una guarda sus propios datos. Para pasar datos de una a otra usa *Respaldo → Importar / sincronizar*.

## Probarla en la computadora

```powershell
node servidor-local.js
```

Luego abre http://localhost:8765

## Archivos

- `app/index.html`: estructura
- `app/styles.css`: diseño y temas
- `app/app.js`: lógica (base de datos local, inicio de sesión, bloqueo, formularios, orden, respaldo)
- `app/sw.js`: funcionamiento sin conexión
- `app/manifest.webmanifest`, `app/icons/`: instalación como app
- `servidor-local.js`: servidor para probar en la computadora
- `generar-apk.ps1`: genera la APK
- `android/`, `capacitor.config.json`, `package.json`: proyecto Android (Capacitor)
- `.github/workflows/pages.yml`: publica la carpeta `app` en GitHub Pages
