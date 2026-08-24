"""
ThreatSense — ML Threat Detection Engine
Ensemble: Isolation Forest + Random Forest + Gradient Boosting + LSTM with Attention
"""
import os, logging, numpy as np, pandas as pd, joblib, torch, torch.nn as nn
from dataclasses import dataclass
from typing import Dict, List, Optional
from sklearn.ensemble import IsolationForest, RandomForestClassifier, GradientBoostingClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

logger = logging.getLogger("threatsense.ml")


@dataclass
class TelemetryFeatures:
    user_id: str
    hour_of_day: int
    day_of_week: int
    is_weekend: bool
    source_ip_country: str
    is_new_ip: bool
    is_new_country: bool
    bytes_sent: float
    bytes_received: float
    event_type_encoded: int
    process_encoded: int
    failed_logins_1h: int
    distinct_ips_1h: int
    events_last_5m: int
    avg_bytes_baseline: float
    byte_deviation: float
    login_hour_deviation: float
    geo_distance_km: float


@dataclass
class ThreatPrediction:
    anomaly_score: float
    threat_type: str
    confidence: float
    severity: str
    mitre_technique: str
    explanation: Dict[str, float]
    is_threat: bool


class BehaviourLSTM(nn.Module):
    def __init__(self, input_size=16, hidden_size=128, num_layers=2, dropout=0.3):
        super().__init__()
        self.lstm = nn.LSTM(input_size, hidden_size, num_layers, batch_first=True, dropout=dropout)
        self.attention = nn.MultiheadAttention(hidden_size, num_heads=4, batch_first=True)
        self.classifier = nn.Sequential(
            nn.Linear(hidden_size, 64), nn.ReLU(), nn.Dropout(0.2),
            nn.Linear(64, 32), nn.ReLU(), nn.Linear(32, 1), nn.Sigmoid()
        )

    def forward(self, x):
        out, _ = self.lstm(x)
        attn, _ = self.attention(out, out, out)
        return self.classifier(attn[:, -1, :])


class ThreatDetectionEngine:
    MITRE_MAP = {
        "brute_force": "T1110", "data_exfiltration": "T1041",
        "privilege_escalation": "T1078", "lateral_movement": "T1021",
        "anomalous_behaviour": "T1078.004", "malware": "T1059",
        "insider_threat": "T1078.001", "ddos": "T1498",
    }
    SEVERITY_THRESHOLDS = [(0.0, 0.4, "low"), (0.4, 0.6, "medium"), (0.6, 0.8, "high"), (0.8, 1.01, "critical")]

    def __init__(self, model_dir="ml/models"):
        self.model_dir = model_dir
        os.makedirs(model_dir, exist_ok=True)
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self.isolation_forest = None
        self.random_forest = None
        self.gradient_boosting = None
        self.lstm_model = None
        self.feature_names: List[str] = []
        self.is_trained = False
        self._try_load()

    def _feature_cols(self):
        return ["hour_of_day","day_of_week","is_weekend","is_new_ip","is_new_country",
                "bytes_sent","bytes_received","event_type_encoded","process_encoded",
                "failed_logins_1h","distinct_ips_1h","events_last_5m",
                "avg_bytes_baseline","byte_deviation","login_hour_deviation","geo_distance_km"]

    def _to_array(self, f: TelemetryFeatures):
        return np.array([f.hour_of_day, f.day_of_week, int(f.is_weekend),
                         int(f.is_new_ip), int(f.is_new_country),
                         f.bytes_sent, f.bytes_received, f.event_type_encoded, f.process_encoded,
                         f.failed_logins_1h, f.distinct_ips_1h, f.events_last_5m,
                         f.avg_bytes_baseline, f.byte_deviation, f.login_hour_deviation,
                         f.geo_distance_km], dtype=np.float32)

    def _severity(self, score):
        for lo, hi, label in self.SEVERITY_THRESHOLDS:
            if lo <= score < hi:
                return label
        return "low"

    def train(self, df: pd.DataFrame) -> Dict:
        cols = self._feature_cols()
        self.feature_names = cols
        X = df[cols].fillna(0).values
        y = df["label"].values
        X_scaled = self.scaler.fit_transform(X)

        normal_mask = y == "normal"
        self.isolation_forest = IsolationForest(n_estimators=200, contamination=0.08, random_state=42, n_jobs=-1)
        self.isolation_forest.fit(X_scaled[normal_mask])

        y_enc = self.label_encoder.fit_transform(y)
        X_tr, X_te, y_tr, y_te = train_test_split(X_scaled, y_enc, test_size=0.2, stratify=y_enc, random_state=42)
        self.random_forest = RandomForestClassifier(n_estimators=300, max_depth=15, class_weight="balanced", random_state=42, n_jobs=-1)
        self.random_forest.fit(X_tr, y_tr)
        self.gradient_boosting = GradientBoostingClassifier(n_estimators=200, learning_rate=0.05, max_depth=6, random_state=42)
        self.gradient_boosting.fit(X_tr, y_tr)

        self._train_lstm(df, cols)
        self.is_trained = True
        self._save()
        return {"trained_on": len(df), "classes": list(self.label_encoder.classes_),
                "report": classification_report(y_te, self.random_forest.predict(X_te))}

    def _train_lstm(self, df, cols, seq_len=20):
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        seqs, labels = [], []
        for _, grp in df.groupby("user_id"):
            grp = grp.sort_values("timestamp") if "timestamp" in grp else grp
            X = self.scaler.transform(grp[cols].fillna(0).values)
            y = (grp["label"] != "normal").astype(int).values
            for i in range(len(X) - seq_len):
                seqs.append(X[i:i+seq_len])
                labels.append(int(y[i+seq_len-1]))
        if len(seqs) < 50:
            logger.warning("Insufficient data for LSTM training")
            return
        X_t = torch.tensor(np.array(seqs), dtype=torch.float32).to(device)
        y_t = torch.tensor(labels, dtype=torch.float32).unsqueeze(1).to(device)
        self.lstm_model = BehaviourLSTM(input_size=len(cols)).to(device)
        opt = torch.optim.Adam(self.lstm_model.parameters(), lr=1e-3)
        loss_fn = nn.BCELoss()
        ds = torch.utils.data.TensorDataset(X_t, y_t)
        dl = torch.utils.data.DataLoader(ds, batch_size=64, shuffle=True)
        for epoch in range(20):
            self.lstm_model.train()
            for xb, yb in dl:
                opt.zero_grad()
                loss_fn(self.lstm_model(xb), yb).backward()
                opt.step()
        torch.save(self.lstm_model.state_dict(), f"{self.model_dir}/lstm.pt")

    def predict(self, f: TelemetryFeatures) -> ThreatPrediction:
        if not self.is_trained:
            return self._rule_fallback(f)
        arr = self._to_array(f)
        xs  = self.scaler.transform(arr.reshape(1, -1))
        iso_raw    = self.isolation_forest.decision_function(xs)[0]
        anomaly    = float(np.clip(1 - (iso_raw + 0.5), 0, 1))
        rf_probs   = self.random_forest.predict_proba(xs)[0]
        gb_probs   = self.gradient_boosting.predict_proba(xs)[0]
        rf_idx     = int(np.argmax(rf_probs));  rf_cls = self.label_encoder.classes_[rf_idx]; rf_conf = float(rf_probs[rf_idx])
        gb_idx     = int(np.argmax(gb_probs));  gb_cls = self.label_encoder.classes_[gb_idx]; gb_conf = float(gb_probs[gb_idx])
        if rf_cls == gb_cls:
            final_cls, conf = rf_cls, rf_conf * 0.6 + gb_conf * 0.4
        else:
            final_cls, conf = (rf_cls, rf_conf * 0.5) if rf_conf >= gb_conf else (gb_cls, gb_conf * 0.5)
        score     = 0.5 * anomaly + 0.5 * conf if final_cls != "normal" else anomaly
        score     = round(min(score, 1.0), 4)
        importances = dict(zip(self.feature_names, self.random_forest.feature_importances_.tolist()))
        return ThreatPrediction(
            anomaly_score=round(anomaly, 4), threat_type=final_cls, confidence=round(conf, 4),
            severity=self._severity(score), mitre_technique=self.MITRE_MAP.get(final_cls, "T1078"),
            explanation=importances, is_threat=score >= 0.4 and final_cls != "normal"
        )

    def predict_sequence(self, features: List[TelemetryFeatures]) -> float:
        if not self.lstm_model or len(features) < 2:
            return 0.0
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.lstm_model.eval()
        seq = self.scaler.transform(np.array([self._to_array(f) for f in features]))
        t   = torch.tensor(seq, dtype=torch.float32).unsqueeze(0).to(device)
        with torch.no_grad():
            return round(float(self.lstm_model(t).item()), 4)

    def _rule_fallback(self, f: TelemetryFeatures) -> ThreatPrediction:
        score, ttype = 0.0, "normal"
        if f.failed_logins_1h > 5:       score, ttype = 0.75, "brute_force"
        if f.bytes_sent > 1e8:            score, ttype = max(score, 0.65), "data_exfiltration"
        if f.is_new_country and f.is_new_ip: score, ttype = max(score, 0.55), "anomalous_behaviour"
        if f.distinct_ips_1h > 20:        score, ttype = max(score, 0.60), "lateral_movement"
        return ThreatPrediction(anomaly_score=score, threat_type=ttype, confidence=score,
                                severity=self._severity(score), mitre_technique=self.MITRE_MAP.get(ttype, "T1078"),
                                explanation={}, is_threat=score >= 0.4)

    def _save(self):
        joblib.dump(self.scaler,            f"{self.model_dir}/scaler.pkl")
        joblib.dump(self.label_encoder,     f"{self.model_dir}/label_encoder.pkl")
        joblib.dump(self.isolation_forest,  f"{self.model_dir}/isolation_forest.pkl")
        joblib.dump(self.random_forest,     f"{self.model_dir}/random_forest.pkl")
        joblib.dump(self.gradient_boosting, f"{self.model_dir}/gradient_boosting.pkl")
        joblib.dump(self.feature_names,     f"{self.model_dir}/feature_names.pkl")
        logger.info(f"Models saved → {self.model_dir}")

    def _try_load(self):
        try:
            self.scaler            = joblib.load(f"{self.model_dir}/scaler.pkl")
            self.label_encoder     = joblib.load(f"{self.model_dir}/label_encoder.pkl")
            self.isolation_forest  = joblib.load(f"{self.model_dir}/isolation_forest.pkl")
            self.random_forest     = joblib.load(f"{self.model_dir}/random_forest.pkl")
            self.gradient_boosting = joblib.load(f"{self.model_dir}/gradient_boosting.pkl")
            self.feature_names     = joblib.load(f"{self.model_dir}/feature_names.pkl")
            lstm_path = f"{self.model_dir}/lstm.pt"
            if os.path.exists(lstm_path) and self.feature_names:
                self.lstm_model = BehaviourLSTM(input_size=len(self.feature_names))
                self.lstm_model.load_state_dict(torch.load(lstm_path, map_location="cpu"))
                self.lstm_model.eval()
            self.is_trained = True
            logger.info("Pre-trained models loaded.")
        except FileNotFoundError:
            logger.warning("No pre-trained models — rule-based fallback active.")


_instance: Optional[ThreatDetectionEngine] = None

def get_engine() -> ThreatDetectionEngine:
    global _instance
    if _instance is None:
        _instance = ThreatDetectionEngine()
    return _instance
