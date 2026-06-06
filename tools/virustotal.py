import vt 
from langchain.tools import tool
from config import config
from datetime import datetime

# Umbrales de clasificación
MALICIOUS_THRESHOLD = 5
SUSPICIOUS_DETECTIONS_MIN = 1 
SUSPICIOUS_SCORE_MIN = 3

def _classify(malicious: int, suspicious: int) -> str:
    """Clasifica el nivel de amenaza según las detecciones."""
    if malicious >= MALICIOUS_THRESHOLD:
        return "MALICIOSO"
    if malicious >= SUSPICIOUS_DETECTIONS_MIN or suspicious >= SUSPICIOUS_SCORE_MIN:
        return "SOSPECHOSO"
    
    return "BENIGNO "


def _format_timestamp(fecha: datetime | None) -> str:
    """Formatea un datetime a string legible"""

    if not fecha:
        return "N/A"
    
    return fecha.strftime("%Y-%m-%d %H:%M:%S")


@tool
def virustotal_lookup(indicator: str, indicator_type: str) -> str:
    """
    Consulta VirusTotal sobre un indicador (IP, hash o dominio).

    Args:
        indicator: El IOC a investigar (ej: '8.8.8.8', 'd41d8cd...', 'evil.com').
        indicator_type: Tipo del IOC. Debe ser 'ip', 'hash' o 'domain'.

    Returns:
        Reporte estructurado con detecciones, clasificación y contexto.
    """

    # Mapeo de tipo -> endpoint de VT
    endpoints = {
        "ip": f"/ip_addresses/{indicator}",
        "hash": f"/files/{indicator}",
        "domain": f"/domains/{indicator}"
    }

    if indicator_type not in endpoints:
        return f"Error: tipo '{indicator_type}' no soportado. Usar: ip, hash, domain."
    
    try:
        with vt.Client(config.VIRUSTOTAL_API_KEY) as client:
            obj = client.get_object(endpoints[indicator_type])
    
            # Detecciones
            stats = obj.last_analysis_stats
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            harmless = stats.get("harmless", 0)
            undetected = stats.get("undetected", 0)
            total = malicious + suspicious + harmless + undetected


            extra_context = []

            if indicator_type == "hash":
                # Familia de malware si VT la identificó
                threat_label = getattr(obj, "popular_threat_classification", None)
                if threat_label:
                    family = threat_label.get("suggested_threat_label", "N/A")
                    extra_context.append(f"Familia sugerida: {family}")
                # Nombres y tipo de archivo
                file_type = getattr(obj, "type_description", "N/A")
                extra_context.append(f"Tipo de archivo: {file_type}")

            elif indicator_type == "ip":
                country = getattr(obj, "country", "N/A")
                asn = getattr(obj, "asn", "N/A")
                as_owner = getattr(obj, "as_owner", "N/A")
                extra_context.append(f"País: {country} | ASN: {asn} ({as_owner})")

            elif indicator_type == "domain":
                registrar = getattr(obj, "registrar", "N/A")
                creation = _format_timestamp(getattr(obj, "creation_date", None))
                extra_context.append(f"Registrar: {registrar} | Creado: {creation}")

            # Timestamp del análisis real de VT (no del momento en que corremos la tool)
            last_analysis = _format_timestamp(getattr(obj, "last_analysis_date", None))

            # Clasificación
            verdict = _classify(malicious, suspicious)

            extra_str = "\n            ".join(extra_context) if extra_context else "Sin contexto adicional"

            return f"""ANÁLISIS VIRUSTOTAL
            Indicador: {indicator} ({indicator_type})
            Detecciones: {malicious} maliciosas, {suspicious} sospechosas de {total} engines
            Clasificación: {verdict}
            Último análisis VT: {last_analysis}
            {extra_str}"""

    except vt.APIError as e:
        # Errores específicos de la API: key inválida, rate limit, IOC no encontrado
        if e.code == "NotFoundError":
            return f"VirusTotal: indicador '{indicator}' no encontrado en su base de datos."
        if e.code == "QuotaExceededError":
            return "VirusTotal: cuota de API excedida. Reintentar más tarde."
        return f"VirusTotal API error ({e.code}): {e.message}"

    except Exception as e:
        # Cualquier otro error inesperado (red, parsing, etc.)
        return f"Error inesperado en VirusTotal: {str(e)}"