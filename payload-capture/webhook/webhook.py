from flask import Flask, request, jsonify
from json import dumps

app = Flask(__name__)

@app.route('/webhook', methods=['POST'])
def webhook():
    # Read the AdmissionReview that ctrdac sent
    payload = request.get_json()
    
    # Print it as valid JSON
    print("Received Payload:", dumps(payload, indent=4))
    
    # Write it to payload.json, flushed at once so it can be inspected while ctrdac waits
    with open("payload.json", "w") as jsonfile:
        jsonfile.write(dumps(payload, indent=4))
        jsonfile.flush()  # Write to disk immediately
    
    # Allow every container: this webhook only captures payloads
    return jsonify({"allowed": True, "status": "OK"})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8443, ssl_context=('cert.pem', 'privkey.pem'))

