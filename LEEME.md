# Mi Biblioteca 📚🎬

App para el celular (PWA) para registrar libros, películas, series, documentales y cualquier otro tipo que agregues.

## Qué incluye

- **Inicio de sesión** con contraseña o PIN (se guarda cifrada con hash, solo en el teléfono).
- **Bloqueo automático configurable**: por inactividad (1 min a 1 h, o nunca) y al salir de la app (inmediato, 15 s, 30 s, 1 min, 5 min, 15 min o solo al cerrarla).
- **7 temas**: Rosa, Café y flores, Clásico (máquina de escribir), Noche, Bosque, Lavanda y Océano.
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
- La app te recuerda hacer un respaldo si pasan más de 14 días.

> Si olvidas la contraseña no se puede recuperar: se borran los datos del teléfono y se restaura el último respaldo del correo.

## Probarla en la computadora

```powershell
node servidor-local.js
```

Luego abre http://localhost:8765

## Instalarla en el celular

Para instalarse en el celular, la app necesita estar publicada en una dirección **https**. Opciones gratuitas:

1. **Netlify Drop** (la más fácil): entra a https://app.netlify.com/drop y arrastra la carpeta `app`. Te da una dirección https.
2. **GitHub Pages**: sube la carpeta `app` a un repositorio y activa Pages.

Después, en el celular:
- **Android (Chrome)**: abre la dirección → menú ⋮ → *Instalar app*.
- **iPhone (Safari)**: abre la dirección → *Compartir* → *Agregar a inicio*.

Tus datos **no** se suben a ese servidor: solo se descargan los archivos de la app, y todo lo que registras queda en tu teléfono.

## Archivos

- `app/index.html`: estructura
- `app/styles.css`: diseño y temas
- `app/app.js`: lógica (base de datos local, inicio de sesión, bloqueo, formularios, orden, respaldo)
- `app/sw.js`: funcionamiento sin conexión
- `app/manifest.webmanifest`, `app/icons/`: instalación como app
- `servidor-local.js`: servidor para probar en la computadora
