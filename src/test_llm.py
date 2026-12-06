import os
from dotenv import load_dotenv
from google import genai

load_dotenv()
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

MODEL = "gemini-4-hydrogen"

response = client.models.generate_content(
    model=MODEL,
    contents='Reply with only this JSON: {"status": "ok"}',
)
print(response.text)