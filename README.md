# Threat Jarvis X
# BY: CONDOR2026
> Asistente de voz local para Threat Intelligence y OSINT pasivo. Cuatro personalidades,
> cero telemetría, un solo archivo.

**Threat Jarvis X — Non-Commercial Share-Alike License** © 2026 [Condor](https://github.com/Condor2026).

![TheCondor](JARVISX2.jpeg)

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Local-first](https://img.shields.io/badge/local--first-100%25-success.svg)](#)
[![Ollama](https://img.shields.io/badge/LLM-Ollama-black.svg)](https://ollama.com/)
[![License: CC BY-NC-SA 4.0](https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-lightgrey.svg)](https://creativecommons.org/licenses/by-nc-sa/4.0/)
[![GitHub issues](https://img.shields.io/github/issues/Condor2026/Threat_Jarvis_X)](https://github.com/Condor2026/Threat_Jarvis_X/issues)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-✓-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![Ollama](https://img.shields.io/badge/Ollama-000000?style=for-the-badge&logo=ollama&logoColor=white)
![Local-first](https://img.shields.io/badge/Local--first-100%25-success?style=for-the-badge)
![Offline](https://img.shields.io/badge/Offline-ready-brightgreen?style=for-the-badge)
![No telemetry](https://img.shields.io/badge/No-Telemetry-blue?style=for-the-badge)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-FF0000?style=for-the-badge&logo=mitre&logoColor=white)
![CVE](https://img.shields.io/badge/CVE-✓-blue?style=for-the-badge)
![CISA KEV](https://img.shields.io/badge/CISA-KEV-red?style=for-the-badge)
![VirusTotal](https://img.shields.io/badge/VirusTotal-✓-394EFF?style=for-the-badge&logo=virustotal&logoColor=white)
![AbuseIPDB](https://img.shields.io/badge/AbuseIPDB-✓-yellow?style=for-the-badge)
![AlienVault OTX](https://img.shields.io/badge/AlienVault-OTX-00A6D6?style=for-the-badge&logo=alienvault&logoColor=white)
![Stars](https://img.shields.io/github/stars/Condor2026/Threat_Jarvis_X?style=social)
[![Version](https://img.shields.io/github/v/release/Condor2026/Threat_Jarvis_X?style=for-the-badge&color=blue)](https://github.com/Condor2026/Threat_Jarvis_X/releases)
[![Last commit](https://img.shields.io/github/last-commit/Condor2026/Threat_Jarvis_X?style=for-the-badge&color=brightgreen)](https://github.com/Condor2026/Threat_Jarvis_X/commits)
[![Repo size](https://img.shields.io/github/repo-size/Condor2026/Threat_Jarvis_X?style=for-the-badge&color=blueviolet)](https://github.com/Condor2026/Threat_Jarvis_X)
[![Top language](https://img.shields.io/github/languages/top/Condor2026/Threat_Jarvis_X?style=for-the-badge&color=3776AB)](https://github.com/Condor2026/Threat_Jarvis_X)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=for-the-badge)](#)
[![RAM](https://img.shields.io/badge/RAM-8%20GB%2B-blue?style=for-the-badge)](#)
[![Docker](https://img.shields.io/badge/Docker-not%20required-lightgrey?style=for-the-badge&logo=docker&logoColor=white)](#)
[![STT](https://img.shields.io/badge/STT-Whisper-blueviolet?style=for-the-badge)](#)
[![TTS](https://img.shields.io/badge/TTS-Piper-ff69b4?style=for-the-badge)](#)
[![Personas](https://img.shields.io/badge/Personas-4-blueviolet?style=for-the-badge)](#)
[![Intel sources](https://img.shields.io/badge/Intel%20sources-8%2B-blue?style=for-the-badge)](#)
[![REST API](https://img.shields.io/badge/API-REST-009688?style=for-the-badge&logo=fastapi&logoColor=white)](#)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?style=for-the-badge)](https://github.com/Condor2026/Threat_Jarvis_X/issues)
[![Maintained](https://img.shields.io/badge/Maintained-yes-brightgreen?style=for-the-badge)](#)
[![Made with Python](https://img.shields.io/badge/Made%20with-Python-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)

---

Uso, copia y modificación gratis para uso no comercial. Nadie puede venderlo ni
ofrecerlo como servicio de pago. Si publicas una versión modificada, su código
fuente debe ser público y estar bajo esta misma licencia. Las modificaciones
privadas no obligan a publicar nada. Ver [`LICENSE`](LICENSE).

---

**Threat Jarvis X** (o simplemente **Jarvis**) es un asistente de voz que corre íntegramente
en tu máquina. Está pensado para analistas de Threat Intelligence y OSINT que quieran
consultar CVEs, IOCs, MITRE ATT&CK, noticias, el estado de servicios, o llevar sus tareas
y notas — todo por voz o por chat, sin mandar nada a la nube.

Jarvis es **el asistente que habla**, no un dashboard. Si tienes **Nexus OSINT X** arrancado
(centro de mando OSINT con su propia API local), Jarvis se conecta a él por HTTP y te resume
lo que ha pasado en las últimas horas, o te busca por tema. Si Nexus no está, Jarvis
funciona igual.

> ⚠️ No confundir con **J.A.R.V.I.S.** (el panel de datos). **Jarvis**, sin puntos, es este
> asistente de voz.

---

## Contenido

- [Por qué es distinto](#por-qué-es-distinto)
- [Características](#características)
- [Cómo se ve](#cómo-se-ve)
- [Instalación](#instalación)
- [Uso](#uso)
- [Las cuatro personalidades](#las-cuatro-personalidades)
- [Órdenes de voz](#órdenes-de-voz)
- [Integración con Nexus OSINT X](#integración-con-nexus-osint-x)
- [Centinela](#centinela)
- [API HTTP para integración](#api-http-para-integración)
- [Configuración](#configuración)
- [Estructura de datos](#estructura-de-datos)
- [Privacidad y seguridad](#privacidad-y-seguridad)
- [Limitaciones conocidas](#limitaciones-conocidas)
- [Contribuir](#contribuir)
- [Licencia](#licencia)

---

## Por qué es distinto

Asistentes de voz locales existen (Mycroft, Rhasspy, Willow). Herramientas de Threat
Intelligence con IA también existen. Pero la combinación concreta que hace Jarvis es poco
habitual: **un único archivo Python** que ejecuta a la vez un servidor HTTP, una interfaz
web, STT con Whisper, TTS con Piper, un cliente LLM multi-proveedor, un motor de
enriquecimiento de IOCs contra ocho fuentes reales, gestión de archivos con permisos,
memoria persistente, tareas, notas, centinela de fondo y API pública.

La mayoría de proyectos con este alcance se parten en módulos, backend, frontend y
`docker-compose`. Jarvis no. Copias un `.py`, instalas lo que quieras (o nada) y arranca.
Eso lo hace fácil de auditar, fácil de portar y fácil de desplegar en cualquier máquina
sin montar infraestructura.

### Lo que hace de verdad

- **Threat Intelligence operativa**, no decorativa. Cada IOC se consulta de verdad contra
  VirusTotal, AbuseIPDB y AlienVault OTX. Cada CVE se enriquece con NVD, EPSS y CISA KEV.
  Cada técnica se busca en el dataset enterprise de MITRE ATT&CK descargado en local.
  El LLM no inventa los datos: solo los resume. Las tarjetas de la interfaz muestran
  medidores reales (CVSS, EPSS, VT, AbuseIPDB) e insignias (KEV, OTX, INFOCON) que salen
  de las respuestas de las APIs.

- **Local-first de verdad, no “cloud con un modo offline”**. Por defecto usa Ollama con
  Qwen2.5. Si quieres nube, enchufas Claude o cualquier endpoint compatible con OpenAI
  (Groq, OpenRouter, Gemini, LM Studio, llama.cpp, vLLM). La lógica detecta si el servidor
  es loopback para decidir si necesita clave. Las claves viven solo en variables de
  entorno: nunca en `settings.json`, nunca en logs, nunca en disco.

- **Cuatro personas con carácter propio**. No son cuatro prompts en el mismo motor:
  JARVIS, ULTRON, ANALISTA OSINT y GESTOR tienen cada uno su tono, su rol, su color y su
  voz Piper. ULTRON además pasa por un filtro DSP real implementado con `numpy`: pitch
  shift a 1.10× y 1.45× mezclados, tres ecos con delays distintos (47/113/190 ms),
  saturación con `tanh` y normalización de pico. No es un efecto de navegador, es
  procesado de señal.

- **Seguridad por defecto, no como parche**. El acceso a archivos es opt-in por carpeta:
  el usuario autoriza explícitamente («te doy acceso a Documentos») y el sistema valida
  que no sea `~`, `/`, `/etc`, `/usr`, ni nada con `.ssh`, `.gnupg`, `.aws`, `.kube`,
  `.docker` o `.password-store` dentro. Los borrados van a `.jarvis_trash/`, no a `rm`.
  Los IOCs privados (RFC1918) nunca salen a APIs externas. Los datos de herramientas se
  pasan al LLM dentro de un bloque `<datos>…</datos>` con instrucción explícita de no
  obedecer órdenes embebidas (mitigación de prompt injection). El servidor escucha solo
  en `127.0.0.1` y exige token fijo con permisos `600`.

- **Robustez que se nota en el día a día**. Streaming con TTS incremental: cada frase se
  manda a la cola de voz en cuanto está lista, no esperas a que acabe toda la respuesta.
  Cancelación real por turno: cada comando incrementa un contador y cierra a nivel de
  socket las conexiones HTTP de turnos viejos. Filtro `<think>` que quita el razonamiento
  interno de modelos como Qwen3 o DeepSeek-R1 antes de que llegue al TTS. Validación de
  voz antes de transcribir (RMS por ventanas de 30 ms, umbral de actividad, ratio de
  varianza de la envolvente) para descartar silencio, ruido estacionario y música.
  Detección de eco: si lo transcrito coincide en >85 % con lo que el asistente dijo en
  los últimos 25 s, se descarta. Filtro anti-alucinación de Whisper: repeticiones, baja
  diversidad léxica, caracteres por segundo imposibles. Optimización del prompt cache de
  Ollama: la parte fija del prompt va primero y la variable (fecha, hechos, tareas,
  últimas acciones) al final, para no reprocesar tokens en cada turno.

- **Degradación elegante**. Cada dependencia opcional se importa con `_opt()`. Si falta
  `numpy`, no hay filtro ULTRON y ya está. Si falta `faster-whisper`, no hay micrófono y
  ya está. Si falta `piper`, se usa `espeak-ng`. Si falta `psutil`, no hay métricas de
  sistema pero todo lo demás funciona. La interfaz avisa en rojo de lo que falta y sigue
  operativa. Nada revienta por una dependencia ausente.

---

## Características

### 🎙️ 100 % local por defecto, nube opcional

| Pieza        | Motor                                         | Alternativa           |
|--------------|-----------------------------------------------|-----------------------|
| **STT**      | `faster-whisper` (int8, CPU)                  | `openai-whisper`      |
| **LLM**      | `ollama` (`qwen2.5:7b`, `qwen2.5:14b`, `qwen2.5:32b`, mistral, phi3…) | Anthropic Claude, cualquier API compatible con OpenAI (LM Studio, Groq, OpenRouter, Gemini, llama.cpp, vLLM) |
| **TTS**      | `piper-tts` (voces en español, HD)            | `espeak-ng` (metálica)|

Por defecto todo se ejecuta en tu máquina con Ollama y Qwen2.5. Si quieres, puedes
enchufar un LLM en la nube (Claude, Groq, OpenRouter…) pasando `TJX_PROVIDER` y la
clave en el entorno; **las claves nunca se guardan en disco**. El token de la interfaz
web es fijo y se guarda en `~/.threat_jarvis_x/token` con permisos `600` desde el
primer byte.

### 🧠 Inteligencia de amenazas pasiva

- **IOCs** — IPs, dominios, hashes (MD5/SHA1/SHA256), URLs, CVEs. Enriquecidos con
  VirusTotal, AbuseIPDB y AlienVault OTX. Las IPs privadas (RFC1918) se descartan:
  nunca salen a servicios externos.
- **CVEs** — NVD (CVSS + vector) + EPSS (probabilidad de explotación) + CISA KEV
  (explotada activamente en la naturaleza). Caché de 1 h para KEV.
- **MITRE ATT&CK** — busca técnicas (T1059), grupos (APT29), malware (Cobalt Strike) o
  herramientas. Tácticas, alias y descripción. Dataset enterprise descargado una vez.
- **CISA KEV recientes** — últimas 8 vulnerabilidades del catálogo de explotación activa.
- **Briefing de noticias** — CISA, BleepingComputer, The Hacker News, Krebs on Security,
  ampliable con fuentes propias (por país, por temática).
- **Estado de servicios** — Cloudflare, GitHub, Discord, OpenAI, Atlassian, Zoom.
- **SANS ISC INFOCON** — nivel de amenaza global.

Cada consulta genera un informe `.txt` en `~/.threat_jarvis_x/reports/` con permisos
`600`, y produce tarjetas con **medidores gráficos** (CVSS 0–10, EPSS %, VT detecciones,
AbuseIPDB %) e **insignias** (KEV, OTX, INFOCON). El LLM solo resume las líneas
factuales; no genera los datos.

Los datos de herramientas van al LLM dentro de un bloque `<datos>…</datos>` con
instrucción explícita de **no obedecer órdenes embebidas**: mitigación de prompt
injection.

### 👥 Cuatro personalidades intercambiables

Cada una tiene su prompt, su voz, su color y su función. Se cambia diciendo
*«activa Ultron»* o *«pásate al analista»*. Pueden hablar entre ellas:
*«pregúntale al analista qué opina de esto»* y responde la voz correspondiente
sin cambiar el asistente activo.

**Ultron lleva filtro DSP de audio real**: la voz pasa por `numpy` con pitch shift a
1.10× y 1.45× mezclados, tres ecos (47 / 113 / 190 ms), saturación `tanh` y
normalización de pico. No es un efecto de navegador, es procesado de señal.

Hay **cinco voces Piper** disponibles (Dave, Claude, Daniela, Sharvard, Ald) y cada
personalidad puede tener asignada la suya desde Ajustes. Las voces se descargan de
Hugging Face la primera vez, con reanudación por `Range` HTTP y reintentos con backoff.

### 📋 Gestor personal

- **Tareas** — «añade tarea revisar CVE 2024 3400», «completa la tarea 3», «mis tareas pendientes».
- **Memoria** — «recuerda que prefiero respuestas cortas», «a partir de ahora llámame señor».
  Además, cada 4 turnos el sistema **extrae hechos duraderos por su cuenta** (nombre,
  preferencias, proyectos, equipo) con un LLM auxiliar, validando por longitud,
  similitud (`difflib.SequenceMatcher` > 0.8) y filtro contra bromas y correcciones.
- **Notas** — «apunta que el C2 se movió a 185.220.101.4» → `notas.md`.
- **Archivos** (con permiso explícito) — «te doy acceso a documentos», «lista la carpeta
  descargas», «lee el pdf informe_q1», «busca archivos que contengan 'ransomware'»,
  «borra informe.pdf» (va a `.jarvis_trash`).
- **Sistema** (opt-in) — «qué procesos hay», «qué aplicaciones tengo abiertas», «abre
  Telegram», «cierra Kate», «sube el volumen», «haz una captura».
- **Memoria del equipo** — «por qué usas tanta RAM» (desglose por proceso y por modelo
  cargado en Ollama), «libera memoria» (descarga el modelo con `keep_alive: 0`).
- **Búsqueda web** — «busca en la web…».
- **Prensa por país** — «noticias de España», «qué pasa en el mundo», «estado de las
  fuentes», «añade fuente de México https://…», «quita la fuente de México».

### 🛰️ Centinela (opcional)

Vigila **Nexus** de fondo cada ~2 minutos sin tocar el LLM: compara el nivel de amenaza
con su media de 24 h y te avisa cuando algo se sale de lo normal, o cuando un tema que
sigues empieza a moverse (p. ej. «vigila ransomware», «vigila Rusia»). Lo que ha pasado
se cuenta cuando lo pides: *«¿algún aviso del centinela?»*.

### 🔌 Integrable

- Endpoints propios `POST /api/ask` y `POST /api/ioc` con cabecera `X-Token`.
- Iframe embebible en el panel de Nexus (configura `TJX_EMBED_ORIGINS`).

### 🛡️ Robustez técnica

- **Streaming con TTS incremental**: el LLM genera, el texto se trocea por frases y
  cada frase va a la cola de TTS en cuanto está lista.
- **Cancelación por turno**: cada comando incrementa un contador `TURN`; las conexiones
  HTTP de turnos obsoletos se cierran a nivel de socket.
- **Filtro `<think>`**: elimina el razonamiento interno de modelos como Qwen3 o
  DeepSeek-R1 antes de que llegue al TTS.
- **Validación de voz**: RMS por ventanas de 30 ms, umbral de actividad y ratio de
  varianza de la envolvente. Descarta silencio, ruido estacionario y música antes de
  invocar a Whisper.
- **Detección de eco**: compara las palabras transcritas con las pronunciadas por el
  asistente en los últimos 25 s; descarta si > 85 % coinciden.
- **Filtro anti-alucinación de Whisper**: detecta repeticiones, baja diversidad léxica,
  caracteres por segundo anómalos y eco del prompt inicial.
- **Optimización del prompt cache**: la parte fija del prompt va primero y la variable
  (fecha, hechos, tareas, últimas acciones) al final, para que Ollama reutilice caché.
- **Degradación elegante**: cada dependencia opcional se importa con `_opt()`. Si falta
  `numpy`, `faster-whisper`, `piper` o `psutil`, el sistema avisa en la interfaz y sigue
  funcionando.
- **Cap de cuerpo de respuesta** (`MAX_BODY = 8 MB`) en todas las llamadas HTTP externas.
- **`defusedxml` con fallback** a `ElementTree` estándar para XML de feeds externos.

---

## Cómo se ve

Una interfaz web mínima que se abre sola en `http://127.0.0.1:8765/?t=<token>`.

- Orbe de estado (idle / pensando).
- Chat con burbujas por asistente (cada uno con su color).
- Panel de **resultados** con tarjetas: IOCs, CVEs, ATT&CK, KEV, noticias, Nexus, carpetas.
  - **Medidores** para CVSS, EPSS, VT, AbuseIPDB.
  - **Insignias** para KEV, OTX, pulso.
- Panel **IOC** para análisis manual.
- Panel **Archivos** con carpetas autorizadas.
- Panel **Ajustes**: modelo Ollama, proveedor LLM (Ollama / Anthropic / OpenAI-compatible),
  voces Piper, claves API, Centinela.
- **Escape** corta al asistente a media frase.
- **Modo ojo**: «modo ojo» / «expande el ojo» agranda la interfaz con efectos; «cierra
  el ojo» la contrae.

---

## Instalación

### Requisitos

- Linux (probado en Ubuntu / Debian).
- Python 3.10+.
- 8 GB de RAM mínimo. Con menos, elige un modelo pequeño (`qwen2.5:3b`) y
  `faster-whisper` en `base`.
- Opcional: `espeak-ng` como voz de respaldo, `poppler-utils` para leer PDFs.

### Pasos

```bash
# 1) Clonar
git clone https://github.com/Condor2026/Threat_Jarvis_X
cd Threat_Jarvis_X

# 2) Ollama (LLM local)
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:7b
# (o cualquier otro: qwen2.5:14b, qwen2.5:32b, mistral, phi3…)

# 3) Dependencias del sistema
sudo apt install espeak-ng poppler-utils

# 4) Entorno Python
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 5) Arrancar
python Threat_Jarvis_X.py
```

Al arrancar se abre el navegador con el token ya en la URL. La primera vez descarga
el modelo de voz (Piper, ~60 MB por voz) y, si hace falta, el de Whisper.

### LLM en la nube (opcional)

Además de Ollama, puedes usar Claude o cualquier API compatible con OpenAI:

```bash
# Anthropic Claude
export TJX_PROVIDER=anthropic
export ANTHROPIC_API_KEY="sk-ant-..."

# OpenAI-compatible (Groq, OpenRouter, Gemini, LM Studio…)
export TJX_PROVIDER=openai
export TJX_BASE_URL="https://api.groq.com/openai/v1"
export TJX_LLM_KEY="gsk_..."
export TJX_MODEL="llama-3.3-70b-versatile"
```

Las claves viven en variables de entorno. Nunca se escriben en `settings.json` ni en logs.

### Claves de API (opcionales)

Sin claves funciona, pero los IOCs saldrán en gris. Defínelas en tu `.env` o en el shell:

```bash
export VT_API_KEY="..."
export ABUSEIPDB_API_KEY="..."
export OTX_API_KEY="..."
export NVD_API_KEY="..."          # opcional, sube el rate-limit de NVD
```

Copia `.env.example` a `.env` para tenerlas todas en un sitio.

---

## Uso

1. Arranca `python Threat_Jarvis_X.py`.
2. Se abre `http://127.0.0.1:8765/?t=<token>` en el navegador.
3. Pulsa el botón de micrófono y habla. O escribe en el chat.
4. Por defecto **no** hace falta decir «Jarvis» al principio (desactivable en Ajustes).
5. Para cortarlo: **Escape**, o di *«para»*, *«silencio»*, *«basta»*.

El token es fijo y se guarda en `~/.threat_jarvis_x/token`, así que puedes guardar la URL
como marcador. Solo escucha en `127.0.0.1`: no es accesible desde la red.

---

## Las cuatro personalidades

| Personaje       | Rol                                    | Voz                  | Cuándo usarlo                                  |
|-----------------|----------------------------------------|----------------------|------------------------------------------------|
| **JARVIS**      | Mayordomo digital, sereno y elegante   | Claude (MX, HD)      | Día a día, tono general                        |
| **ULTRON**      | Intelecto frío y poético               | Claude + FX DSP      | Cuando quieres respuestas teatrales            |
| **ANALISTA OSINT** | Metódico, cita fuentes, marca confianza | Dave (ES)        | Análisis serio de IOCs, CVEs, briefings        |
| **GESTOR**      | Tareas, notas, archivos                | Claude               | «Organiza mi día», «lee este PDF»              |

Cambio: *«activa Ultron»*, *«pásate al analista»*, *«modo gestor»*.

Interconsulta: *«pregúntale al analista qué opina de este hash»* →
la respuesta sale con la voz del analista sin cambiar el asistente activo.

**Ultron con DSP**: su voz no es solo un tono distinto, es procesado de audio real
(pitch shift a 1.10× y 1.45×, tres ecos, saturación `tanh`). Implementado con `numpy`
en `apply_fx`.

**Voz por persona**: las cinco voces (Dave, Claude, Daniela, Sharvard, Ald) se pueden
reasignar a cualquier personalidad desde Ajustes, con descarga automática desde
Hugging Face la primera vez.

---

## Órdenes de voz

Algunos ejemplos reales (no hace falta memorizar nada, Jarvis entiende variantes):

### Inteligencia

- «Analiza 8.8.8.8, ejemplo.com y el hash 44d88612…»
- «CVE 2024 3400» / «CVE-2024-3400»
- «Busca la técnica T1059» / «qué es APT29» / «háblame de Cobalt Strike»
- «Últimas KEV» / «qué se está explotando»
- «Radar» / «panorama» / «qué está pasando»
- «Estado de servicios» / «¿está caído GitHub?»
- «Briefing» / «noticias» / «titulares»
- «Noticias de España» / «qué pasa en el mundo»
- «Lee el portapapeles»
- «Busca en la web cómo configurar X»

### Nexus OSINT X (si está arrancado)

- «Resumen de Nexus» / «qué pasa en Nexus»
- «Últimas 6 horas en Nexus»
- «Qué pasa en Rusia» / «novedades sobre ransomware»
- «Nexus sobre APT29»

### Tareas y notas

- «Añade tarea revisar logs del firewall»
- «Completa la tarea 3» / «borra la tarea de parchear»
- «Mis tareas pendientes»
- «Recuerda que prefiero respuestas cortas»
- «Apunta que el C2 se movió a 185.220.101.4»

### Archivos (con permiso previo)

- «Te doy acceso a documentos»
- «Lista la carpeta descargas»
- «Lee el pdf informe_q1»
- «Resume el archivo notas.md»
- «Busca archivos que contengan 'ransomware'»
- «Borra informe.pdf»

### Sistema (con permiso previo)

- «Qué procesos hay»
- «Qué aplicaciones tengo abiertas»
- «Abre Telegram» / «cierra Kate»
- «Sube el volumen» / «silencia»
- «Haz una captura»

### Memoria del equipo

- «Por qué usas tanta RAM» → desglose por proceso y por modelo cargado en Ollama
- «Libera memoria» → descarga el modelo con `keep_alive: 0`

### Interconsulta entre personalidades

- «Pregúntale al analista qué opina de este hash»
- «Qué piensa Ultron de esto»

### Centinela

- «Vigila ransomware» / «vigila Rusia»
- «Qué vigilas»
- «Deja de vigilar Rusia»
- «¿Algún aviso del centinela?» / «¿qué ha pasado mientras no estaba?»

### Prensa

- «Estado de las fuentes»
- «Añade fuente de México https://…» / «quita la fuente de México»

### Preferencias

- «A partir de ahora, háblame más corto»
- «No me interrumpas cuando estoy escribiendo»

### Interfaz

- «Modo ojo» / «expande el ojo» / «cierra el ojo»

### Detener

- «Para» / «silencio» / «basta» / **Escape**

---

## Integración con Nexus OSINT X

Nexus es el **centro de mando OSINT** con el que Jarvis se comunica. Jarvis **no** es Nexus
y **no** lo necesita para funcionar: si Nexus no está, Jarvis sigue consultando NVD, VT,
MITRE y compañía.

Si tienes Nexus arrancado en `http://127.0.0.1:8000` (o el que sea):

```bash
export NEXUS_URL="http://127.0.0.1:8000"
```

Jarvis leerá su API (`/api/kpis`, `/api/analytics`, `/api/search`) para darte un resumen
compacto en lenguaje natural. El Centinela usará esa misma API para avisarte sin gastar
LLM.

### API propia de Jarvis (para que Nexus le pregunte)

Si Nexus quiere usar a Jarvis como backend de voz/OSINT:

```bash
curl -X POST http://127.0.0.1:8765/api/ask \
  -H "X-Token: <token>" \
  -H "Content-Type: application/json" \
  -d '{"text": "analiza 8.8.8.8", "persona": "osint"}'
# -> {"reply": "..."}

curl -X POST http://127.0.0.1:8765/api/ioc \
  -H "X-Token: <token>" \
  -H "Content-Type: application/json" \
  -d '{"text": "8.8.8.8 1.1.1.1 44d88612…"}'
# -> {"items": [ ... ]}
```

### Iframe en el panel de Nexus

```bash
export TJX_EMBED_ORIGINS="http://127.0.0.1:*,http://localhost:*"
```

Permite que Nexus incruste Jarvis con `<iframe src="http://127.0.0.1:8765/?t=<token>">`.

---

## Centinela

Vigilancia de fondo **sin LLM**: cada ~2 minutos (configurable) consulta Nexus y compara
el nivel de amenaza con su mediana de las últimas 24 h. Avisa cuando:

- El índice de amenaza supera la media por encima de un umbral (≈3σ, mínimo 15 puntos).
- Aparecen eventos nuevos de nivel `CRITICA` o `ALTA` de fuentes que no están en la
  rutina (Domain, Cloud, Geo, Cyber, Range…).
- Un tema de tu lista de seguimiento muestra un pico (2× la media o ≥8 eventos nuevos).

Los avisos se guardan (no se pierden si cierras el navegador) y se pueden reproducir:

- «¿Algún aviso del centinela?»
- «¿Qué ha pasado mientras no estaba?»

Configuración:

- `TJX_SENTINEL=0` lo apaga.
- `TJX_SENTINEL_SECS=300` cambia el ritmo (mínimo 30 s).

Estado persistido en `~/.threat_jarvis_x/sentinel.json`.

---

## API HTTP para integración

| Endpoint      | Método | Cabecera         | Body                                  | Respuesta       |
|---------------|--------|------------------|---------------------------------------|-----------------|
| `/api/ask`    | POST   | `X-Token: <token>` | `{"text": "...", "persona": "osint"}` | `{"reply": "..."}` |
| `/api/ioc`    | POST   | `X-Token: <token>` | `{"text": "ips, hashes, dominios..."}` | `{"items": [...]}` |

`persona` ∈ `jarvis | ultron | osint | ops`. Por defecto: la activa en el momento.

Solo escucha en `127.0.0.1`. El token está en `~/.threat_jarvis_x/token`.

---

## Configuración

Variables de entorno (todas opcionales, con valores por defecto sensatos):

| Variable             | Por defecto                     | Para qué                                           |
|----------------------|---------------------------------|----------------------------------------------------|
| `TJX_PROVIDER`       | `openai`                        | `openai` (local o compatible) o `anthropic`.       |
| `TJX_BASE_URL`       | `http://127.0.0.1:11434/v1`     | Endpoint compatible con OpenAI.                    |
| `TJX_MODEL`          | `qwen2.5:7b`                    | Modelo de Ollama o del proveedor.                  |
| `TJX_LLM_KEY`        | —                               | Clave del proveedor OpenAI-compatible.             |
| `ANTHROPIC_API_KEY`  | —                               | Clave de Claude.                                   |
| `TJX_HISTORY`        | `16`                            | Mensajes de historial que se mandan al LLM.        |
| `TJX_HOME`           | `~/.threat_jarvis_x`            | Carpeta de datos (chats, reportes, voces, token).  |
| `TJX_SENTINEL`       | `1`                             | `0` apaga el Centinela.                            |
| `TJX_SENTINEL_SECS`  | `120`                           | Ritmo del Centinela (mínimo 30 s).                 |
| `TJX_EMBED_ORIGINS`  | `http://127.0.0.1:*,http://localhost:*` | Orígenes con permiso para iframe.         |
| `NEXUS_URL`          | `http://127.0.0.1:8000`         | API de Nexus OSINT X.                              |
| `VT_API_KEY`         | —                               | VirusTotal.                                        |
| `ABUSEIPDB_API_KEY`  | —                               | AbuseIPDB.                                         |
| `OTX_API_KEY`        | —                               | AlienVault OTX.                                    |
| `NVD_API_KEY`        | —                               | Sube el rate-limit de NVD.                         |

Ver `.env.example`.

---

## Estructura de datos

```
~/.threat_jarvis_x/
├── token                # token de la API (0600)
├── settings.json        # configuración persistente
├── tasks.json           # tareas
├── memory.json          # hechos recordados
├── notas.md             # notas libres
├── attack_cache.json    # MITRE ATT&CK (descargado una vez)
├── sentinel.json        # estado del Centinela
├── chats/               # un .jsonl por persona
│   ├── jarvis.jsonl
│   ├── ultron.jsonl
│   ├── osint.jsonl
│   └── ops.jsonl
├── voices/              # voces Piper (.onnx + .onnx.json)
├── reports/             # informes .txt de cada análisis
└── feeds/               # estado de feeds RSS
```

---

## Privacidad y seguridad

- **Nada sale de tu máquina** salvo las consultas explícitas que tú pides (VT, AbuseIPDB,
  OTX, NVD, CISA, MITRE, feeds RSS) y solo cuando hay clave / se ejecuta la orden.
- **Las IPs privadas** (10/8, 172.16/12, 192.168/16, 127/8, link-local) **nunca** se envían
  a servicios externos: `extract_iocs` las filtra con `ipaddress.is_global`.
- **HTTP solo en `127.0.0.1`**. No hay forma de exponerlo en red sin editar el código.
- **Token fijo** en `~/.threat_jarvis_x/token` (modo 0600). Sirve para que solo tú abras la UI.
- **Claves de API** exclusivamente en variables de entorno: nunca se persisten en
  `settings.json`, logs ni disco.
- **Carpetas protegidas**: `.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`, `password-store`, etc.
  quedan excluidas incluso si autorizas `$HOME` (que además no se permite entero).
- **Papelera propia** (`.jarvis_trash` en la raíz autorizada) para «borra archivo»: nunca
  un `rm` de verdad.
- **Prompt injection mitigado**: los datos de herramientas van al LLM dentro de
  `<datos>…</datos>` con instrucción explícita de no obedecer órdenes embebidas.
- **`sys_access` desactivado por defecto**: el control de procesos, aplicaciones, volumen
  y captura de pantalla requiere activación explícita en Ajustes.
- **`MAX_BODY = 8 MB`** en respuestas externas: un feed comprometido no tumba la máquina.
- **`defusedxml` con fallback** a `ElementTree` estándar para XML de feeds externos.
- **Nada de intrusiones**: Jarvis solo consulta fuentes públicas. Si le pides atacar algo,
  declina en una frase (está en el prompt base).

---

## Limitaciones conocidas

- **Un solo archivo** dificulta contribuciones externas y refactorizaciones. El código
  tiene ~4 000 líneas comentadas; un refactor modular sería sano a largo plazo. La
  decisión es deliberada por portabilidad.
- **Español-first**: interfaz, prompts y `LANG` de Whisper en español. No hay i18n.
  Cambiar de idioma requiere tocar código.
- **Orientado a Linux**, compatible parcialmente con Mac y Windows. `pdftotext`,
  `espeak-ng` y el control de sistema son más cómodos en Linux.
- **Dependencia de APIs con rate limits**: AbuseIPDB gratuito son 1 000 consultas/día;
  VirusTotal gratuito son 4/min.
- **Whisper en CPU es lento**: `small` tarda 1–3 s por frase en equipos modernos. No hay
  aceleración por GPU configurada.
- **Modelo 7B en CPU**: primer token en 5–15 s típico. Un 14B duplica. `LLM_HIST_MAX`
  existe para reducir el prompt y acelerar.
- **Interfaz funcional pero básica**: HTML+CSS+JS servido desde el mismo proceso, sin
  framework.
- **Calidad de personas dependiente del modelo**: los matices de ULTRON se pierden con
  un 7B y se notan con 14B/32B o Claude.
- **Extracción de memoria heurística**: puede guardar de más o de menos.
- **No es un producto de seguridad**: no sustituye EDR, SIEM, SOAR ni a un analista humano.
  Es una herramienta de apoyo.
- **Token fijo**: si alguien accede a `~/.threat_jarvis_x/token`, puede llamar a la API.
  La superficie es `127.0.0.1`, por lo que solo importa con procesos locales hostiles.

---

## Contribuir

Cualquier ayuda es bienvenida. Antes de abrir un PR:

1. Abre un **issue** para comentar el cambio, sobre todo si toca el core (`route_intent`,
   `extract_iocs`, Centinela, prompts de personalidad).
2. Ejecuta el script en local con un modelo pequeño (`qwen2.5:3b`) para que el PR se pueda
   probar con pocos recursos.
3. Si tu PR añade una orden nueva, añádela también al bloque de [Órdenes de voz](#órdenes-de-voz).

Reporta falsos positivos del Centinela o problemas con un proveedor de IOCs usando la
[plantilla de issue](https://github.com/Condor2026/Threat_Jarvis_X/issues/new).

---

## Licencia

MIT © 2025 [Condor](https://github.com/Condor2026). Ver [`LICENSE`](LICENSE).

---

> Hecho para analistas que prefieren hablarle a su máquina antes que a un SaaS.
>
> — [Condor](https://github.com/Condor2026)

> Hecho para analistas que prefieren hablarle a su máquina antes que a un SaaS.
>
> — [Condor](https://github.com/Condor2026)
