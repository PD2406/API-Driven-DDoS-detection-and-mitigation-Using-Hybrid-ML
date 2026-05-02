"""
models/ensemble.py
Soft-voting ensemble: CNN + LSTM + RF + XGBoost.
"""

import os
import numpy as np

MODEL_DIR = os.getenv("MODEL_DIR", "models/saved")
THRESHOLD = float(os.getenv("DETECTION_THRESHOLD", "0.65"))
TIMESTEPS = 5
WEIGHTS   = {"cnn": 0.30, "lstm": 0.30, "rf": 0.20, "xgb": 0.20}


class EnsembleDetector:
    """
    Load all four models and expose a single predict() method.

    Usage:
        detector = EnsembleDetector()
        detector.load_models()
        result = detector.predict(feature_vector)   # np.ndarray (1, N)
    """

    def __init__(self):
        # typed as Optional so Pylance doesn't complain before load_models()
        self._cnn  = None
        self._lstm = None
        self._rf   = None
        self._xgb  = None
        self._window_buffer: list = []
        self.loaded = False

    # ── public ────────────────────────────────────────────────────────────────

    def load_models(self):
        import joblib
        import tensorflow as tf  # type: ignore

        print("[Ensemble] Loading models ...")
        self._cnn  = tf.keras.models.load_model(os.path.join(MODEL_DIR, "cnn_model.h5"))
        self._lstm = tf.keras.models.load_model(os.path.join(MODEL_DIR, "lstm_model.h5"))
        self._rf   = joblib.load(os.path.join(MODEL_DIR, "rf_model.pkl"))
        self._xgb  = joblib.load(os.path.join(MODEL_DIR, "xgb_model.pkl"))
        self.loaded = True
        print("[Ensemble] All models loaded.")

    def predict(self, X: np.ndarray) -> dict:
        """
        X : np.ndarray shape (1, n_features) — already scaled.
        Returns dict with is_attack, confidence, and per-model probabilities.
        """
        if not self.loaded:
            raise RuntimeError("Call load_models() before predict().")

        n = X.shape[1]

        # CNN  — input (1, n, 1)
        cnn_prob = float(
            self._cnn.predict(X.reshape(1, n, 1), verbose=0).flatten()[0]  # type: ignore[union-attr]
        )

        # LSTM — sliding window buffer
        self._window_buffer.append(X.flatten().tolist())
        if len(self._window_buffer) > TIMESTEPS:
            self._window_buffer.pop(0)

        if len(self._window_buffer) == TIMESTEPS:
            seq = np.array(self._window_buffer, dtype=np.float32).reshape(1, TIMESTEPS, n)
            lstm_prob = float(
                self._lstm.predict(seq, verbose=0).flatten()[0]  # type: ignore[union-attr]
            )
        else:
            lstm_prob = cnn_prob   # not enough history yet

        # RF & XGBoost
        rf_prob  = float(self._rf.predict_proba(X)[:, 1][0])   # type: ignore[union-attr]
        xgb_prob = float(self._xgb.predict_proba(X)[:, 1][0])  # type: ignore[union-attr]

        ensemble = (
            WEIGHTS["cnn"]  * cnn_prob  +
            WEIGHTS["lstm"] * lstm_prob +
            WEIGHTS["rf"]   * rf_prob   +
            WEIGHTS["xgb"]  * xgb_prob
        )

        return {
            "is_attack":  bool(ensemble >= THRESHOLD),
            "confidence": round(ensemble,  4),
            "cnn_prob":   round(cnn_prob,  4),
            "lstm_prob":  round(lstm_prob, 4),
            "rf_prob":    round(rf_prob,   4),
            "xgb_prob":   round(xgb_prob,  4),
        }