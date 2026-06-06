# IOC Investigation Agent

Agente de IA defensivo para triage automatizado de IOCs (Indicators of Compromise) en flujos SOC L1.

Recibe una IP, hash o dominio y devuelve un veredicto estructurado (MALICIOSO / SOSPECHOSO / BENIGNO) con evidencia, razonamiento y recomendaciones operacionales. Construido con LangGraph + Gemini, orquesta consultas a multiples fuentes de threat intelligence y combina la evidencia de forma autonoma.

---

## Problema que resuelve

Un analista SOC L1 recibe alertas con IOCs que necesita enriquecer manualmente: abrir VirusTotal, despues AbuseIPDB, buscar contexto, y armar un veredicto. Este flujo toma minutos por IOC y se repite cientos de veces al dia.

Este agente automatiza esa investigacion: en una sola consulta produce un reporte con evidencia citada, veredicto calibrado y acciones recomendadas listas para escalar o cerrar.

---

## Caracteristicas

- Deteccion automatica del tipo de IOC (IP / hash MD5/SHA1/SHA256 / dominio) via regex.
- Agente ReAct que decide que herramientas consultar segun el tipo de IOC.
- Multiples fuentes de threat intel combinadas para reducir falsos positivos:
  - VirusTotal (reputacion tecnica y familia de malware).
  - AbuseIPDB (reputacion comunitaria y reportes humanos).
- Razonamiento sobre evidencia conflictiva entre fuentes.
- Veredicto con nivel de confianza (alta / media / baja).
- Recomendaciones tecnicamente precisas (bloqueo, hunting, escalacion).
- CLI simple para integracion con otros flujos.

---

## Stack tecnologico

- Python 3.10+
- LangChain + LangGraph (orquestacion del agente ReAct)
- Google Gemini (`gemini-2.5-flash` como LLM)
- vt-py (cliente oficial de VirusTotal)
- requests (consultas REST a AbuseIPDB)
- python-dotenv (gestion de secretos)

---

## Instalacion

```bash
# Clonar el repositorio
git clone https://github.com/limitles22/ioc-investigation-agent.git
cd ioc-investigation-agent

# Crear entorno virtual
python -m venv env

# Activar (Windows)
.\env\Scripts\activate

# Activar (Linux/Mac)
source env/bin/activate

# Instalar dependencias
pip install -r requirements.txt
```

---

## Configuracion

Copiar `.env.example` a `.env` y completar las API keys:

```bash
cp .env.example .env
```

Variables requeridas:

```
GEMINI_API_KEY=tu_key_de_google_ai_studio
VIRUSTOTAL_API_KEY=tu_key_de_virustotal
ABUSEIPDB_API_KEY=tu_key_de_abuseipdb
```

Donde conseguir las keys:

- Gemini: https://aistudio.google.com/apikey
- VirusTotal: https://www.virustotal.com/gui/my-apikey (free tier: 4 req/min)
- AbuseIPDB: https://www.abuseipdb.com/account/api (free tier: 1000 req/dia)

---

## Uso

```bash
# Investigar una IP
python main.py 8.8.8.8

# Investigar un hash
python main.py d41d8cd98f00b204e9800998ecf8427e

# Investigar un dominio
python main.py suspicious-domain.com
```

---

## Ejemplo de salida

```
==========================================
  IOC INVESTIGATION REPORT
==========================================
  IOC: 34136ff6b07b30293c589e25253dce91ade3323011fc55f36349bd468729d20a
  Tipo: hash
  Timestamp: 2026-06-05 14:32:18
==========================================

EVIDENCIA RECOLECTADA
  - VirusTotal: 57 maliciosas, 0 sospechosas de 70 engines. Clasificacion: MALICIOSO.
  - Contexto adicional: Familia: trojan.jalapeno/msil. Tipo: Win32 EXE.

RAZONAMIENTO
  VirusTotal reporta alto numero de detecciones (57/70) con familia identificada
  como trojan.jalapeno/msil. Evidencia consistente y alta cobertura de engines.

==========================================
  VEREDICTO: MALICIOSO (Confianza: alta)
==========================================

RECOMENDACION OPERACIONAL
  - Bloquear el hash en EDR/AV de endpoint y firewalls de red.
  - Iniciar hunting interno para identificar sistemas comprometidos.
  - Escalar a L2 para analisis forense si se encuentran hits internos.
==========================================
```

---

## Arquitectura

```
investigation_agent/
|-- .env                    # API keys (no versionado)
|-- .env.example            # Template de configuracion
|-- .gitignore
|-- requirements.txt
|-- config.py               # Configuracion centralizada
|-- main.py                 # CLI principal
|
|-- tools/                  # Herramientas del agente
|   |-- __init__.py
|   |-- virustotal.py       # @tool: VirusTotal API
|   |-- abuseipdb.py        # @tool: AbuseIPDB API
|
|-- agent/                  # Definicion del agente
    |-- __init__.py
    |-- investigator.py     # Agente ReAct con LangGraph
    |-- prompt.py           # System prompt del agente
```

Flujo de ejecucion:

```
CLI (main.py)
  -> detecta tipo (regex)
  -> invoca agente

Agente ReAct (Gemini)
  -> razona: que tools usar?
  -> VirusTotal (siempre)
  -> AbuseIPDB (solo para IPs)
  -> combina evidencia
  -> clasifica y recomienda

Reporte estructurado
```

---

## Limitaciones

- Dependencia de free tiers: las APIs gratuitas tienen rate limits (VT: 4 req/min, AbuseIPDB: 1000/dia).
- Sin cache: cada consulta llama a las APIs sin reutilizar resultados recientes.
- Sin persistencia: cada ejecucion es independiente, no hay historial de IOCs investigados.
- El LLM puede generar contexto tecnico inexacto: las recomendaciones son guiadas por reglas en el prompt, pero requieren supervision humana.

---

## Roadmap

- [ ] Cache local (SQLite) para evitar consultas repetidas.
- [ ] Modo batch: investigar lista de IOCs desde CSV.
- [ ] Exportar reportes a JSON / Markdown.
- [ ] Integracion con Splunk/Elastic para recibir IOCs desde alertas.
- [ ] Sumar Shodan y ThreatFox como fuentes adicionales.
- [ ] Dashboard web con Streamlit.

---

## Notas de diseno

- Un solo agente ReAct, no multi-agente: el flujo es lineal (detectar -> consultar -> razonar -> reportar) y no requiere coordinacion entre roles especializados.
- Tools independientes: cada herramienta recibe solo el IOC y su tipo. El LLM orquesta y combina contextos, no las tools entre si.
- Veredicto más confianza: los IOCs no son binarios. Calibrar la confianza permite al analista priorizar mejor.
- Recomendaciones tecnicas restringidas por prompt: el prompt evita errores comunes (ej: recomendar bloqueo desde SIEM, que solo detecta).

---

## Autor

Nico - Blue Team-focused Security Analyst

- GitHub: [limitles22](https://github.com/limitles22)
- Portfolio: [limitles22.github.io](https://limitles22.github.io)

---

## Licencia

MIT