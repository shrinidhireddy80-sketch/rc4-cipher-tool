from flask import Flask, render_template, request
from rc4 import encrypt_text, decrypt_text

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def index():
    result = ""
    error = ""
    text = ""
    key = ""
    mode = "encrypt"
    fmt = "hex"

    if request.method == "POST":
        text = request.form.get("text", "")
        key = request.form.get("key", "")
        mode = request.form.get("mode", "encrypt")
        fmt = request.form.get("format", "hex")

        try:
            if not text:
                raise ValueError("Please enter text to process.")
            if not key:
                raise ValueError("Please enter a secret key.")

            if mode == "encrypt":
                result = encrypt_text(text, key, fmt)
            else:
                result = decrypt_text(text, key, fmt)
        except Exception as e:
            error = f"Error: {str(e)}"

    return render_template(
        "index.html",
        result=result,
        error=error,
        text=text,
        key=key,
        mode=mode,
        fmt=fmt
    )

if __name__ == "__main__":
    app.run(debug=True)