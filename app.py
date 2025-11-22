from flask import Flask, request, render_template
import joblib
import numpy as np
import scapy.all as scapy

# Load trained model and scaler
model = joblib.load("model.pkl")
scaler = joblib.load("scaler.pkl")

FEATURE_NAMES = [
    "duration", "protocol_type", "src_bytes", "dst_bytes",
    "packet_count", "tcp_count", "udp_count", "icmp_count",
    "serror_rate", "rerror_rate"
]

app = Flask(__name__)

# ✅ Extract 10 simple features from a live packet
def extract_features_live(packet):
    try:
        duration = 1.0  # placeholder (since live packets don’t have duration)
        protocol = packet.proto if hasattr(packet, "proto") else 0
        src_bytes = len(packet.payload) if packet.payload else 0
        dst_bytes = len(packet) - src_bytes
        flag = 1 if packet.haslayer("TCP") else 0
        land = 1 if packet.haslayer("IP") and packet["IP"].src == packet["IP"].dst else 0
        wrong_fragment = 1 if packet.haslayer("IP") and packet["IP"].frag > 0 else 0
        urgent = 1 if packet.haslayer("TCP") and packet["TCP"].urgptr > 0 else 0

        return [duration, protocol, src_bytes, dst_bytes, flag, land, wrong_fragment, urgent, 0, 0]
    except Exception as e:
        print(f"Feature extraction error: {e}")
        return None

@app.route('/')
def home():
    return render_template("index.html")

@app.route('/manual')
def manual():
    return render_template("manual.html", features=FEATURE_NAMES)

@app.route('/predict', methods=['POST'])
def predict():
    try:
        input_data = [float(request.form[f]) for f in FEATURE_NAMES]
        input_array = np.array(input_data).reshape(1, -1)

        expected_features = scaler.n_features_in_
        if input_array.shape[1] != expected_features:
            return render_template(
                "manual.html",
                features=FEATURE_NAMES,
                prediction_text=f"❌ Feature mismatch: Expected {expected_features}, got {input_array.shape[1]}"
            )

        input_scaled = scaler.transform(input_array)
        prediction = model.predict(input_scaled)[0]
        result = "✅ Normal Traffic (Manual)" if prediction == 0 else "🚨 Intrusion Detected! (Manual)"

        return render_template("manual.html", features=FEATURE_NAMES, prediction_text=result)

    except Exception as e:
        return render_template("manual.html", features=FEATURE_NAMES, prediction_text=f"Error: {str(e)}")

@app.route("/monitor")
def monitor():
    try:
        packet = scapy.sniff(count=1)[0]
        features = extract_features_live(packet)

        if features is None:
            return render_template("index.html", prediction_text="❌ Could not extract features from packet")

        features = np.array([features])
        expected_features = scaler.n_features_in_

        if features.shape[1] != expected_features:
            return render_template("index.html", prediction_text=f"❌ Feature mismatch: Expected {expected_features}, got {features.shape[1]}")

        features_scaled = scaler.transform(features)
        prediction = model.predict(features_scaled)[0]

        result = "🚨 Intrusion Detected! (Live)" if prediction == 1 else "✅ Normal Traffic (Live)"
        return render_template("index.html", prediction_text=result)

    except Exception as e:
        return render_template("index.html", prediction_text=f"Error during monitoring: {str(e)}")

if __name__ == "__main__":
    app.run(debug=True)
