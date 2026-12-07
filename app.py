
from flask import Flask, request, render_template_string
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import os
import base64

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Secure Messaging App</title>
    <style>
        body {
            font-family: Arial;
            background: #eef3f8;
            margin: 40px;
        }
        .container {
            max-width: 750px;
            margin: auto;
            background: white;
            padding: 30px;
            border-radius: 12px;
        }
        h1 {
            color: #1769aa;
            text-align: center;
        }
        textarea {
            width: 100%;
            height: 100px;
            padding: 10px;
            box-sizing: border-box;
        }
        button {
            background: #1769aa;
            color: white;
            padding: 12px 25px;
            border: none;
            cursor: pointer;
            border-radius: 5px;
        }
        .result {
            background: #e8f5e9;
            padding: 15px;
            margin-top: 20px;
            border-radius: 8px;
            overflow-wrap: anywhere;
        }
        .data {
            background: #f1f1f1;
            padding: 10px;
            overflow-wrap: anywhere;
        }
    </style>
</head>
<body>
<div class="container">
    <h1>Secure Messaging Web Application</h1>
    <p>Message encryption using AES and RSA</p>

    <form method="POST">
        <label><b>Enter your message:</b></label>
        <textarea name="message" required>{{ message }}</textarea>
        <br><br>
        <button type="submit">Encrypt and Decrypt</button>
    </form>

    {% if encrypted_message %}
    <div class="result">
        <h2>Encryption and Decryption Results</h2>

        <h3>1. Original Message</h3>
        <p>{{ message }}</p>

        <h3>2. AES Encrypted Message</h3>
        <div class="data">{{ encrypted_message }}</div>

        <h3>3. RSA Encrypted AES Key</h3>
        <div class="data">{{ encrypted_key }}</div>

        <h3>4. Decrypted Message</h3>
        <p>{{ decrypted_message }}</p>

        {% if message == decrypted_message %}
        <p><b>Success: Original and decrypted messages match!</b></p>
        {% endif %}
    </div>
    {% endif %}
</div>
</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def home():
    message = ""
    encrypted_message = ""
    encrypted_key = ""
    decrypted_message = ""

    if request.method == "POST":
        message = request.form["message"]

        # Generate a random AES key
        aes_key = AESGCM.generate_key(bit_length=256)

        # Generate a random nonce
        nonce = os.urandom(12)

        # Encrypt the message using AES-GCM
        aes = AESGCM(aes_key)
        ciphertext = aes.encrypt(
            nonce, message.encode("utf-8"), None
        )

        encrypted_message = base64.b64encode(
            nonce + ciphertext
        ).decode("utf-8")

        # Generate RSA public and private keys
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        public_key = private_key.public_key()

        # Encrypt the AES key using RSA
        encrypted_aes_key = public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        encrypted_key = base64.b64encode(
            encrypted_aes_key
        ).decode("utf-8")

        # Recipient decrypts the AES key using RSA
        decrypted_aes_key = private_key.decrypt(
            encrypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # Recipient decrypts the message using AES
        decrypted_message = AESGCM(
            decrypted_aes_key
        ).decrypt(
            nonce, ciphertext, None
        ).decode("utf-8")

    return render_template_string(
        HTML,
        message=message,
        encrypted_message=encrypted_message,
        encrypted_key=encrypted_key,
        decrypted_message=decrypted_message
    )


if __name__ == "__main__":
    app.run(debug=True)
