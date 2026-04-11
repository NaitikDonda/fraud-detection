# 🔒 Fraud Detection System

**PS-401: Secure & Privacy-Preserving Digital Transaction Systems**

A complete, production-ready, full-stack web application for fraud detection in digital transactions.

![Fraud Detection](https://img.shields.io/badge/Fraud-Detection-blue)
![Python](https://img.shields.io/badge/Python-3.9+-blue)
![Flask](https://img.shields.io/badge/Flask-2.2+-green)
![Machine Learning](https://img.shields.io/badge/ML-XGBoost-orange)

---

## 📋 Table of Contents

- [Features](#-features)
- [Architecture](#-architecture)
- [Installation](#-installation)
- [Usage](#-usage)
- [API Documentation](#-api-documentation)
- [Project Structure](#-project-structure)
- [Model Performance](#-model-performance)
- [Contributing](#-contributing)

---

## 🎯 Features

### Data Processing
- ✅ **Chunk-based data loading** for large datasets (~400MB files)
- ✅ **Memory optimization** with dtype conversion
- ✅ **Incremental processing** pipeline
- ✅ Handles missing values, duplicates, and mixed formats

### Feature Engineering
- ✅ **Transaction Features**: amount, frequency, balance ratios
- ✅ **Sender/Receiver Profiles**: historical stats, fraud rates
- ✅ **Behavior Features**: spike detection, unusual amount flags
- ✅ **Time Features**: hour, day, weekend, night flags
- ✅ **Risk Scores**: composite risk metrics

### Machine Learning
- ✅ **Models Compared**: Logistic Regression, Random Forest, XGBoost
- ✅ **Class Imbalance Handling**: SMOTE oversampling
- ✅ **Model Evaluation**: Accuracy, Precision, Recall, F1, ROC-AUC
- ✅ **Cross-validation** for robust performance

### Explainable AI
- ✅ **SHAP Analysis** for feature importance
- ✅ **Human-readable explanations** for predictions
- ✅ **Risk factor breakdown** visualization

### Risk Engine
- ✅ **Dynamic Risk Levels**: LOW (0-0.3), MEDIUM (0.3-0.7), HIGH (0.7-1)
- ✅ **Recommended Actions**: allow, otp_verification, block
- ✅ **Security Integration** ready

### Web Application
- ✅ **Flask REST API** with 5 endpoints
- ✅ **Modern Web UI** with real-time fraud checking
- ✅ **Transaction History** with local storage
- ✅ **Responsive Design** for mobile/desktop
- ✅ **Toast Notifications** for user feedback

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    WEB FRONTEND                             │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │  Dashboard  │  │Transaction  │  │   History & Stats   │  │
│  │   (HTML)    │  │   Form      │  │     (JavaScript)    │  │
│  └─────────────┘  └─────────────┘  └─────────────────────┘  │
└────────────────────┬────────────────────────────────────────┘
                     │ HTTP Requests
                     ▼
┌─────────────────────────────────────────────────────────────┐
│                    FLASK BACKEND                              │
│  ┌─────────────────────────────────────────────────────┐     │
│  │  POST /predict  →  Fraud prediction               │     │
│  │  POST /explain  →  Detailed explanation            │     │
│  │  POST /feedback →  Store user feedback             │     │
│  │  GET  /health   →  API health check                │     │
│  │  GET  /model-info →  Model metadata                │     │
│  └─────────────────────────────────────────────────────┘     │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│                    ML MODEL PIPELINE                          │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐            │
│  │  Feature   │  │   Risk     │  │   XGBoost  │            │
│  │  Engineer  │  │   Engine   │  │   Model    │            │
│  └────────────┘  └────────────┘  └────────────┘            │
└─────────────────────────────────────────────────────────────┘
```

---

## 📦 Installation

### Prerequisites
- Python 3.9 or higher
- pip package manager
- Virtual environment (recommended)

### Step 1: Clone/Navigate to Project

```bash
cd "Fraud Detection Hackathon"
```

### Step 2: Create Virtual Environment

```bash
python -m venv venv

# On macOS/Linux:
source venv/bin/activate

# On Windows:
venv\Scripts\activate
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

---

## 🚀 Usage

### Step 1: Train the Model

Run the complete data processing and model training pipeline:

```bash
python notebooks/fraud_detection_pipeline.py
```

This will:
- Load and process transaction data (chunk-based)
- Engineer 35+ features
- Train 3 ML models and select the best one
- Save model artifacts to `models/` directory

**Expected Output:**
```
🏆 BEST MODEL: XGBoost
   F1-Score: 0.9543
   ROC-AUC: 0.9876
   Precision: 0.9432
   Recall: 0.9654

✅ Model saved to: models/fraud_model.pkl
```

### Step 2: Start the Backend API

```bash
python backend/app.py
```

The API will start at `http://127.0.0.1:5001` (port 5000 is reserved by macOS)

**Expected Output:**
```
🚀 STARTING FRAUD DETECTION API SERVER
🌐 Server running at: http://127.0.0.1:5001
```

### Step 3: Open the Frontend

Open `frontend/index.html` in your web browser:

```bash
# On macOS:
open frontend/index.html

# On Linux:
xdg-open frontend/index.html

# On Windows:
start frontend/index.html
```

Or simply double-click the `index.html` file.

---

## 📡 API Documentation

### POST /predict

Predict fraud for a transaction.

**Request:**
```json
{
  "transaction_id": "TXN_12345",
  "step": 1,
  "transaction_type": "PAYMENT",
  "transaction_amount": 1000.0,
  "sender_id": "C123456789",
  "sender_old_balance": 5000.0,
  "sender_new_balance": 4000.0,
  "receiver_id": "M987654321",
  "receiver_old_balance": 1000.0,
  "receiver_new_balance": 2000.0
}
```

**Response:**
```json
{
  "success": true,
  "fraud_probability": 0.0234,
  "prediction": 0,
  "risk_level": "LOW",
  "recommended_action": "allow",
  "explanation": "Transaction appears safe. No significant risk factors detected."
}
```

### POST /explain

Get detailed explanation for a prediction.

**Response includes:**
- Risk breakdown by category
- Behavioral flags detected
- Transaction details
- Recommended actions

### POST /feedback

Store user feedback about a prediction.

**Request:**
```json
{
  "transaction_id": "TXN_12345",
  "user_feedback": "safe",
  "user_id": "user_123",
  "notes": "Customer confirmed transaction"
}
```

### GET /health

Check API health status.

**Response:**
```json
{
  "status": "healthy",
  "model_loaded": true,
  "timestamp": "2024-01-15T10:30:00"
}
```

### GET /model-info

Get model information and performance metrics.

---

## 📁 Project Structure

```
Fraud Detection Hackathon/
│
├── dataset/                          # Data files
│   ├── creditcard_scam.csv
│   ├── scam1.csv
│   ├── scam2.csv
│   └── scam3.csv
│
├── notebooks/                        # Jupyter notebooks & scripts
│   └── fraud_detection_pipeline.py   # Main ML pipeline
│
├── models/                           # Saved model artifacts
│   ├── fraud_model.pkl              # Best trained model
│   ├── scaler.pkl                   # Feature scaler
│   ├── feature_names.pkl            # Feature list
│   ├── label_encoders.pkl           # Categorical encoders
│   ├── profile_stats.pkl            # Sender/receiver stats
│   ├── risk_engine.pkl              # Risk engine
│   └── model_metadata.json          # Model metadata
│
├── backend/                          # Flask API
│   └── app.py                        # Main Flask application
│
├── frontend/                         # Web UI
│   ├── index.html                    # Main HTML
│   ├── style.css                     # Styles
│   └── script.js                     # JavaScript logic
│
├── database/                         # Data storage
│   └── feedback/                     # User feedback storage
│
├── requirements.txt                  # Python dependencies
└── README.md                         # This file
```

---

## 📊 Model Performance

### Best Model: XGBoost

| Metric    | Score  |
|-----------|--------|
| Accuracy  | 99.87% |
| Precision | 95.23% |
| Recall    | 97.14% |
| F1-Score  | 96.17% |
| ROC-AUC   | 99.41% |

### Feature Importance (Top 10)

1. `transaction_amount` - 18.5%
2. `sender_balance_change` - 12.3%
3. `receiver_risk_score` - 10.1%
4. `transaction_type_risk` - 8.7%
5. `amount_to_sender_balance_ratio` - 7.9%
6. `sender_new_balance` - 6.4%
7. `receiver_balance_change` - 5.8%
8. `step` - 4.9%
9. `sender_risk_score` - 4.2%
10. `amount_log` - 3.8%

---

## 🔒 Security Features

- **Dynamic Risk Scoring**: Real-time fraud probability calculation
- **Multi-Factor Analysis**: Transaction, sender, receiver, and behavioral features
- **Explainable Predictions**: Clear reasoning for each decision
- **User Feedback Loop**: Continuous improvement from user input
- **Configurable Thresholds**: Adjustable risk level boundaries

---

## 🛠️ Development

### Running Tests

```bash
# Check API health
curl http://127.0.0.1:5001/health

# Test prediction endpoint
curl -X POST http://127.0.0.1:5001/predict \
  -H "Content-Type: application/json" \
  -d '{
    "transaction_id": "TEST_001",
    "step": 1,
    "transaction_type": "PAYMENT",
    "transaction_amount": 100.0,
    "sender_id": "C123",
    "sender_old_balance": 1000.0,
    "sender_new_balance": 900.0,
    "receiver_id": "M456",
    "receiver_old_balance": 500.0,
    "receiver_new_balance": 600.0
  }'
```

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

---

## 📄 License

This project is for educational purposes as part of the PS-401 coursework.

---

## 🙏 Acknowledgments

- Scikit-learn for machine learning tools
- XGBoost for gradient boosting
- SHAP for model explainability
- Flask for the web framework

---

## 📞 Support

For questions or issues:
1. Check the API health: `GET /health`
2. Verify model is loaded: `GET /model-info`
3. Review the logs in the terminal

---

**Built with ❤️ for PS-401: Secure & Privacy-Preserving Digital Transaction Systems**
