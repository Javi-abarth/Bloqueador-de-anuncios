# NetShield — DNS Sinkhole en Go para QNAP

Aplicación ligera de bloqueo de anuncios y rastreadores a nivel de red (tipo Pi-hole), escrita en **Go** puro (`CGO_ENABLED=0`), con base de datos **SQLite** embebida (`modernc.org/sqlite`), caché DNS en memoria y panel web en modo oscuro embebido en el binario (`embed.FS`).

## Características

- **Servidor DNS concurrente (UDP y TCP)** en puerto `53` con `github.com/miekg/dns`.
- **Bloqueo O(1) en memoria** (`sync.RWMutex` + `map[string]struct{}`) compatible con listas formato `hosts`, dominios planos, comodines (`*.dominio.com`) y sintaxis AdBlock básica (`||dominio.com^`).
- **Actualización automática** en segundo plano cada 24 horas (configurable vía `BLOCKLIST_REFRESH_HOURS`).
- **Prioridad absoluta de la Whitelist** sobre la Blacklist y las listas de bloqueo.
- **Respuestas Sinkhole inmediatas:** `0.0.0.0` para registros `A` y `::` para `AAAA`.
- **Caché DNS en memoria** thread-safe que respeta el TTL de las respuestas upstream.
- **Registro asíncrono** de consultas (canal + escritura por lotes en SQLite) para no penalizar la latencia DNS.
- **Panel Web de Administración** (puerto `8080`, protegido con `ADMIN_PASSWORD`):
  - **Dashboard:** KPIs (totales, bloqueadas, % bloqueo, cacheadas), gráfico de actividad por horas, Top dominios bloqueados y Top clientes.
  - **Query Log:** Buscador en tiempo real, filtros por acción y botones de 1 clic para añadir a Whitelist o Blacklist.
  - **Configuración:** Gestión de listas de bloqueo, Whitelist/Blacklist, DNS upstream y vaciado de caché.

## Estructura del proyecto

```text
├── cmd/sinkhole/main.go        # Punto de entrada y cierre ordenado
├── internal/
│   ├── config/config.go        # Variables de entorno y valores por defecto
│   ├── dns/
│   │   ├── blocker.go          # Motor O(1), parser de listas y auto-refresh 24h
│   │   ├── cache.go            # Caché DNS thread-safe con TTL
│   │   └── server.go           # Servidor DNS concurrente UDP/TCP
│   ├── storage/sqlite.go       # SQLite (WAL) + batch logger asíncrono
│   └── web/
│       ├── server.go           # API REST, sesiones y embed.FS
│       └── static/index.html   # Panel dark-mode (Tailwind + Alpine.js + Chart.js)
├── Dockerfile                  # Build multi-stage (< 25 MB, CGO_ENABLED=0)
├── docker-compose.yml          # Producción en QNAP Container Station (red qnet)
└── docker-compose.dev.yml      # Pruebas locales (5353/udp, 5353/tcp, 8080)
```

## Variables de entorno

| Variable | Por defecto | Descripción |
| :--- | :--- | :--- |
| `ADMIN_PASSWORD` | `admin` | Contraseña del panel web |
| `DNS_ADDR` | `:53` | Dirección de escucha DNS |
| `HTTP_ADDR` | `:8080` | Dirección de escucha del panel web |
| `UPSTREAM_DNS` | `1.1.1.1:53,9.9.9.9:53` | Servidores DNS upstream separados por coma |
| `DATA_DIR` | `/data` | Directorio persistente para SQLite |
| `BLOCKLIST_REFRESH_HOURS` | `24` | Frecuencia de actualización de listas (horas) |

## Pruebas en local

1. Levanta el entorno de desarrollo:
   ```bash
   docker compose -f docker-compose.dev.yml up -d --build
   ```
2. Abre el panel web en `http://localhost:8080` (contraseña por defecto: `admin`).
3. Verifica el funcionamiento con `dig` o `nslookup`:

   ```bash
   # Dominio legítimo (debe resolver a una IP real)
   dig @127.0.0.1 -p 5353 example.com A

   # Repite la misma consulta para comprobar la caché (debe aparecer como "Cacheado" en el panel y con menor TTL)
   dig @127.0.0.1 -p 5353 example.com A

   # Dominio de publicidad / rastreo incluido en StevenBlack (debe devolver 0.0.0.0)
   dig @127.0.0.1 -p 5353 doubleclick.net A

   # Consulta IPv6 (AAAA) de un dominio bloqueado (debe devolver ::)
   dig @127.0.0.1 -p 5353 doubleclick.net AAAA

   # Consulta por TCP
   dig @127.0.0.1 -p 5353 +tcp example.com A

   # Equivalente con nslookup
   nslookup -port=5353 example.com 127.0.0.1
   nslookup -port=5353 doubleclick.net 127.0.0.1
   ```

4. **Verificar Whitelist:** En el panel web (`Query Log`), pulsa **+ Whitelist** junto a `doubleclick.net` y repite `dig @127.0.0.1 -p 5353 doubleclick.net A`: ahora resolverá a su IP real.

## Despliegue en QNAP Container Station

1. Comprueba el nombre de tu interfaz de red en QNAP (**Network & Virtual Switch**), por ejemplo `eth0`, `eth1` o `qvs0`.
2. Edita [`docker-compose.yml`](docker-compose.yml) y ajusta:
   - `ADMIN_PASSWORD`: pon una contraseña robusta.
   - `iface`: nombre de tu interfaz física/bridge (ej. `eth1`).
   - `subnet` y `gateway`: los de tu red local (ej. `192.168.1.0/24` y `192.168.1.1`).
   - `ipv4_address`: una IP libre fuera del rango DHCP de tu router (ej. `192.168.1.53`).
   - `volumes`: asegúrate de que la ruta `/share/Container/netshield/data` existe o créala desde File Station.
3. En **Container Station → Applications → Create**, pega el contenido de `docker-compose.yml` o ejecútalo por SSH en el NAS:
   ```bash
   docker compose up -d --build
   ```
4. Configura tu router (DHCP) o tus dispositivos para usar la IP estática del contenedor (ej. `192.168.1.53`) como servidor DNS primario.
5. Accede al panel web en `http://192.168.1.53:8080`.
