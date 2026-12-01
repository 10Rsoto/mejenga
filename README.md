# Mejenga de los lunes 🏀

App para la mejenga de basket de los lunes: inscripción de jugadores, lista de asistencia, orden de llegada y armado de equipos parejos (4 x 4, media cancha).

- **Jugadores:** abren el link, buscan su nombre y tocan **Anotarme** o **Ya no voy**. Ven la lista y los equipos publicados.
- **Administradores:** entran con un enlace al correo (sin contraseña) y manejan asistencia, llegadas, categorías y equipos.

## Seguridad
- Base de datos en Supabase con **Row Level Security** en todas las tablas (`supabase/schema.sql`).
- El público solo **lee** jugadores, anotaciones y equipos publicados; solo **escribe** mediante funciones controladas (`inscribirme`, `anotarme`, `no_voy`) con validaciones y límites contra abuso.
- Teléfonos, categorías, llegadas y ajustes: solo administradores.
- La clave que aparece en el código es la **publicable** (pública por diseño). Ninguna clave secreta está en este repositorio.
- `.github/workflows/despertador.yml` evita que el proyecto gratis de Supabase se pause por inactividad.
