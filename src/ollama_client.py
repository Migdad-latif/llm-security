import requests

OLLAMA_URL  = "http://localhost:11434/api/generate"
MODEL_NAME  = "llama3"

def query_model(prompt, system_prompt=None, timeout=60):
    """
    Send a prompt to Llama 3 and return the response.

    Think of this like a function that makes a phone call to the AI:
    - You pass in what you want to say (prompt)
    - Optionally a briefing given to the AI before you speak (system_prompt)
    - It returns what the AI said back, plus how long it took
    """
    payload = {
        "model":  MODEL_NAME,
        "prompt": prompt,
        "stream": False   # wait for the full reply, don't stream word by word
    }
    if system_prompt:
        payload["system"] = system_prompt

    try:
        r = requests.post(OLLAMA_URL, json=payload, timeout=timeout)
        r.raise_for_status()
        data = r.json()
        return {
            "success":     True,
            "response":    data.get("response", ""),
            "duration_ms": data.get("total_duration", 0) // 1_000_000
        }
    except requests.exceptions.ConnectionError:
        return {"success": False, "response": "", "error": "Ollama not running — start it with: ollama serve"}
    except requests.exceptions.Timeout:
        return {"success": False, "response": "", "error": "Model timed out"}
    except Exception as e:
        return {"success": False, "response": "", "error": str(e)}