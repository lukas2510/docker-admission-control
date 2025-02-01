from flask import Flask, request, jsonify
from json import dumps

app = Flask(__name__)

@app.route('/webhook', methods=['POST'])
def webhook():
    # JSON-Payload abrufen
    payload = request.get_json()
    
    # Payload ausgeben (als valides JSON)
    print("Received Payload:", dumps(payload, indent=4))
    
    # Payload in eine Datei schreiben (mit sofortiger Aktualisierung)
    with open("payload.json", "w") as jsonfile:
        jsonfile.write(dumps(payload, indent=4))
        jsonfile.flush()  # Direkt auf die Festplatte schreiben
    
    # Dummy-Antwort zurückgeben
    return jsonify({"allowed": True, "status": "OK"})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8443, ssl_context=('cert.pem', 'privkey.pem'))

