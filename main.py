import argparse
import re
from datetime import datetime
from agent.investigator import investigator_analyzer

IP_PATTERN = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
HASH_PATTERN = r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$"
DOMAIN_PATTERN = r"^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$"


def detect_ioc_type(indicator: str) -> str:
    """Recibe un string y devuelve el tipo de IOC."""

    if re.match(IP_PATTERN, indicator):
        return "ip"
    if re.match(HASH_PATTERN, indicator):
        return "hash"
    if re.match(DOMAIN_PATTERN, indicator):
        return "domain"
    
    raise ValueError(f"IOC invalido: '{indicator}'")


def main():
    parser = argparse.ArgumentParser(
        description="Investigación automatizada de IOCs (IP, hash, dominio)."
    )
    parser.add_argument(
        "ioc",
        help="El IOC a investigar (ej: 8.8.8.8, hash MD5/SHA1/SHA256, o dominio)"
    )
    args = parser.parse_args()

    # Acá ya tenés args.ioc con el valor que el usuario pasó por terminal
    print(f"Investigando: {args.ioc}")

    try:
        ioc_type = detect_ioc_type(args.ioc)
    except ValueError as e:
        print(f"❌ {e}")
        return  # sale de main() sin invocar el agente
    
    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    result = investigator_analyzer.invoke({
    "messages": [{
        "role": "user",
        "content": f"Investigá el IOC '{args.ioc}' de tipo {ioc_type}. Timestamp actual: {current_time}."
    }]
    })
    
    last_message = result["messages"][-1]
    if isinstance(last_message.content, list):
        text = "\n".join(
            block["text"] for block in last_message.content if block.get("type") == "text"
        )
    else:
        text = last_message.content

    print(text)

if __name__ == "__main__":
    main()