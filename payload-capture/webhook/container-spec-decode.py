import base64
import json

# Datei mit dem Payload einlesen
input_file = "payload.json"
output_file = "decoded.json"

def decode_base64_in_json(input_file, output_file):
    try:
        # Lade die JSON-Daten
        with open(input_file, "r") as f:
            data = json.load(f)
        
        # Extrahiere den Base64-Wert
        value_base64 = data.get("request", {}).get("object", {}).get("container", {}).get("spec", {}).get("value", None)
        
        if not value_base64:
            print("Kein Base64-Wert gefunden!")
            return
        
        # Dekodiere den Base64-Wert
        decoded_value = base64.b64decode(value_base64).decode("utf-8")
        
        try:
            # Versuche den dekodierten Wert als JSON zu laden
            decoded_json = json.loads(decoded_value)
            
            # Speichere die dekodierten Daten als formatiertes JSON
            with open(output_file, "w") as f:
                json.dump(decoded_json, f, indent=4)
            
            print(f"Base64-Wert erfolgreich dekodiert und formatiert in {output_file} gespeichert.")
        except json.JSONDecodeError:
            # Wenn der dekodierte Wert kein JSON ist, speichere ihn als Klartext
            with open(output_file, "w") as f:
                f.write(decoded_value)
            
            print(f"Base64-Wert erfolgreich dekodiert, aber nicht als JSON. Rohdaten in {output_file} gespeichert.")
    
    except Exception as e:
        print(f"Fehler: {e}")

# Hauptfunktion aufrufen
decode_base64_in_json(input_file, output_file)
