import os
from google import genai
from google.genai import types

class GeminiLLM:
    def __init__(self):
        self.client = genai.Client(vertexai=True, project=os.environ['GOOGLE_CLOUD_PROJECT'], location=os.environ.get('GOOGLE_CLOUD_LOCATION', 'global'))
        self.model = os.environ['GEMINI_MODEL']

    def generate(self, system, payload):
        response = self.client.models.generate_content(model=self.model, contents=payload, config=types.GenerateContentConfig(system_instruction=system, temperature=0.2))
        return response.text
