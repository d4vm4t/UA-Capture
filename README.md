# OSINT UA Capture — osint_ua_server.py
Pequeña herramienta en Python para dos tareas OSINT / pruebas rápidas:
- Hacer fetch a una URL y mostrar las cabeceras de seguridad detectadas (HSTS, CSP, X-Frame-Options, etc.).
- Levantar un servidor HTTP ligero que captura y muestra en consola las cabeceras User-Agent (y metadatos básicos) de las peticiones entrantes.

## Uso
El script combina dos modos de operación: `fetch` y `serve`. Solo se ejecuta uno por invocación.

### Comprobar cabeceras de seguridad — `--fetch`
Realiza una petición GET a la URL indicada y muestra las cabeceras encontradas (con énfasis en cabeceras de seguridad).
```
python osint_ua_server.py --fetch https://example.com
```
Forzar un User-Agent concreto en la petición:
```
python osint_ua_server.py --fetch https://example.com --ua "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
```
Timeout personalizado (segundos):
```
python osint_ua_server.py --fetch https://example.com --timeout 5
```

### Levantar servidor de captura — `--serve`
Levanta un servidor HTTP simple que responde a GET y POST y muestra en consola la información relevante de cada petición (IP, path, User-Agent, Referer, Accept, X-Forwarded-For).
```
python osint_ua_server.py --serve --host 0.0.0.0 --port 8080
```
*Por defecto el host es 127.0.0.1 y el puerto 8080.*

## Ejemplos
1. Levantar el servidor para pruebas locales:
```
python osint_ua_server.py --serve

curl -I http://127.0.0.1:8080/
```
  Salida:
```
[2025-10-15T19:20:30.123456] GET 127.0.0.1 / UA: curl/7.68.0 | Referer:  | Accept: */* | XFF:
```
2. Hacer fetch y comprobar cabeceras de seguridad:
```
python osint_ua_server.py --fetch https://example.com
```
  Salida:
```
Cabeceras detectadas:
---------------------------------------------------------
Strict-Transport-Security : max-age=31536000; includeSubDomains
Content-Security-Policy  : default-src 'self'; ...
Server                   : ECS (nyb/1D2A)
...
---------------------------------------------------------
Resumen de cabeceras de seguridad (si aparece, es señal de configuración):
 - Strict-Transport-Security: PRESENTE
 - Content-Security-Policy: PRESENTE
 - X-Frame-Options: ---
 ...
```
