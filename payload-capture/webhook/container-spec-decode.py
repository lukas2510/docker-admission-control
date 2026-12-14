import base64
import json

# ctrdac passes the OCI container spec base64-encoded; this script decodes it
input_file = "payload.json"
output_file = "decoded.json"

def decode_base64_in_json(input_file, output_file):
    try:
        # Load the captured payload
        with open(input_file, "r") as f:
            data = json.load(f)
        
        # Extract the base64-encoded container spec
        value_base64 = data.get("request", {}).get("object", {}).get("container", {}).get("spec", {}).get("value", None)
        
        if not value_base64:
            print("No base64 value found.")
            return
        
        # Decode it
        decoded_value = base64.b64decode(value_base64).decode("utf-8")
        
        try:
            # Try to parse the decoded value as JSON
            decoded_json = json.loads(decoded_value)
            
            # Save it as formatted JSON
            with open(output_file, "w") as f:
                json.dump(decoded_json, f, indent=4)
            
            print(f"Decoded the base64 value and saved it as formatted JSON to {output_file}.")
        except json.JSONDecodeError:
            # Not JSON: save the raw text
            with open(output_file, "w") as f:
                f.write(decoded_value)
            
            print(f"Decoded the base64 value, but it is not JSON; saved the raw text to {output_file}.")
    
    except Exception as e:
        print(f"Error: {e}")

# Run
decode_base64_in_json(input_file, output_file)
