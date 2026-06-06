import requests
from langchain.tools import tool
from config import config


ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
REQUEST_TIMEOUT = 10
MAX_AGE_DAYS = 90

# Umbrales de clasificación (score 0-100)
MALICIOUS_THRESHOLD = 75
SUSPICIOUS_THRESHOLD = 25


def _classify_abuse(score: int) -> str:
    """Clasifica una IP según su abuseConfidenceScore."""
    if score >= MALICIOUS_THRESHOLD:
        return "MALICIOSO"
    if score >= SUSPICIOUS_THRESHOLD:
        return "SOSPECHOSO"
    return "BENIGNO"


@tool
def abuseipdb_lookup(ip: str) -> str:
    """
    Consulta AbuseIPDB sobre una dirección IP para evaluar reputación.

    Devuelve score de abuso (0-100), cantidad de reportes, usuarios
    distintos que reportaron, último reporte, tipo de uso y si es nodo Tor.

    Args:
        ip: La dirección IP a investigar (IPv4 o IPv6).

    Returns:
        Reporte estructurado con clasificación (MALICIOSO/SOSPECHOSO/BENIGNO).
    """
    headers = {
        "Key": config.ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": MAX_AGE_DAYS
    }

    try:
        response = requests.get(
            url=ENDPOINT,
            headers=headers,
            params=params,
            timeout=REQUEST_TIMEOUT
        )
        response.raise_for_status()

        result = response.json()["data"]

        # Extracción de campos con defaults seguros
        score = result.get("abuseConfidenceScore", 0)
        total_reports = result.get("totalReports", 0)
        distinct_users = result.get("numDistinctUsers", 0)
        last_reported = result.get("lastReportedAt") or "Nunca"
        usage_type = result.get("usageType") or "N/A"
        is_tor = result.get("isTor", False)

        verdict = _classify_abuse(score)

        return f"""ANÁLISIS ABUSEIPDB
        Indicador: {ip}
        Score: {score}/100
        Clasificación: {verdict}
        Reportes totales: {total_reports}
        Usuarios distintos que reportaron: {distinct_users}
        Último reporte: {last_reported}
        Tipo de uso: {usage_type}
        Es nodo Tor: {is_tor}
        """

    except requests.HTTPError as e:
        code = e.response.status_code
        if code == 401:
            return "ABUSEIPDB: API key inválida."
        if code == 422:
            return f"ABUSEIPDB: IP '{ip}' mal formada."
        if code == 429:
            return "ABUSEIPDB: cuota excedida. Reintentar más tarde."
        return f"ABUSEIPDB: error HTTP {code}."

    except requests.Timeout:
        return "ABUSEIPDB: la API tardó demasiado en responder."

    except requests.ConnectionError:
        return "ABUSEIPDB: no se pudo conectar a la API (problema de red)."

    except Exception as e:
        return f"ABUSEIPDB: error inesperado - {e}"