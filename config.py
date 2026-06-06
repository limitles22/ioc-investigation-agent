import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # API keys principales 
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")


    # Validacion de config crítica 
    @classmethod
    def validate_required_config(cls):
        required_keys= [
            ("GEMINI_API_KEY", cls.GEMINI_API_KEY),
            ("TAVILY_API_KEY", cls.TAVILY_API_KEY),
            ("VIRUSTOTAL_API_KEY", cls.VIRUSTOTAL_API_KEY),
            ("ABUSEIPDB_API_KEY", cls.ABUSEIPDB_API_KEY)
        ]

        missing_keys = [key for key, value in required_keys if not value]

        if missing_keys:
            raise ValueError(f"Se necesitan las siguientes variables de entorno: {', '.join(missing_keys)}")
        
        return True
    
config = Config()