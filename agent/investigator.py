from langgraph.prebuilt import create_react_agent
from langchain_google_genai import ChatGoogleGenerativeAI
from config import config 
from tools.virustotal import virustotal_lookup
from tools.abuseipdb import abuseipdb_lookup
from agent.prompt import INVESTIGATOR_SYSTEM_PROMPT

# Inicializar LLM
llm = ChatGoogleGenerativeAI(
    model="gemini-2.5-flash",
    api_key=config.GEMINI_API_KEY,
    temperature=0.1
)

tools = [virustotal_lookup, abuseipdb_lookup]

investigator_analyzer = create_react_agent(
    model=llm,
    tools=tools,
    prompt=INVESTIGATOR_SYSTEM_PROMPT,
    name="investigator_analyzer"
)

