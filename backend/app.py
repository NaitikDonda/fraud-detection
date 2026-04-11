"""
🔒 Flask Backend API for Fraud Detection System
PS-401: Secure & Privacy-Preserving Digital Transaction Systems

This Flask application provides:
- POST /predict: Fraud prediction endpoint
- POST /explain: Explanation endpoint
- POST /feedback: Feedback storage endpoint
- GET /health: Health check
- GET /model-info: Model information

Author: AI/ML Engineer
Date: 2024
"""

import os
import sys
import json
import joblib
import numpy as np
import pandas as pd
import threading
import time
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify, g
from flask_cors import CORS
from sklearn.preprocessing import StandardScaler

# Optional: Rate limiting (fallback if not installed)
try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address
    RATE_LIMITING_AVAILABLE = True
except ImportError:
    RATE_LIMITING_AVAILABLE = False
    print("⚠️ flask_limiter not installed. Rate limiting disabled.")
    print("   Install with: pip install flask-limiter")

# =============================================================================
# CONFIGURATION
# =============================================================================

# Base paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS_DIR = os.path.join(BASE_DIR, 'models')
DATABASE_DIR = os.path.join(BASE_DIR, 'database')

# Create directories if they don't exist
os.makedirs(DATABASE_DIR, exist_ok=True)
os.makedirs(os.path.join(DATABASE_DIR, 'feedback'), exist_ok=True)

# Data storage files
BLACKLIST_FILE = os.path.join(DATABASE_DIR, 'blacklist.json')
RECEIVER_PROFILES_FILE = os.path.join(DATABASE_DIR, 'receiver_profiles.json')
TRANSACTION_LOG_FILE = os.path.join(DATABASE_DIR, 'transactions.json')
FEEDBACK_FILE = os.path.join(DATABASE_DIR, 'feedback', 'feedback.json')

# =============================================================================
# INITIALIZE FLASK APP
# =============================================================================

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'payguard-secret-key-change-in-production')
CORS(app)  # Enable CORS for all routes

# =============================================================================
# API SECURITY - RATE LIMITING
# =============================================================================

# Rate limiter: 10 requests per minute per user (if available)
if RATE_LIMITING_AVAILABLE:
    limiter = Limiter(
        app=app,
        key_func=get_remote_address,
        default_limits=["10 per minute"],
        storage_uri="memory://",
        storage_options={"check_same_thread": False}
    )
else:
    # Create dummy limiter that does nothing
    class DummyLimiter:
        def limit(self, *args, **kwargs):
            def decorator(f):
                return f
            return decorator
    limiter = DummyLimiter()

# =============================================================================
# API SECURITY - AUTHENTICATION
# =============================================================================

# Simple token storage (in production, use database)
API_TOKENS = {}
VALID_API_KEYS = set()

def generate_api_token(user_id):
    """Generate a secure API token for user."""
    token = secrets.token_urlsafe(32)
    API_TOKENS[token] = {
        'user_id': user_id,
        'created_at': datetime.now().isoformat(),
        'expires_at': (datetime.now() + timedelta(hours=24)).isoformat()
    }
    return token

def validate_token(token):
    """Validate API token."""
    if not token or token not in API_TOKENS:
        return None
    token_data = API_TOKENS[token]
    if datetime.now() > datetime.fromisoformat(token_data['expires_at']):
        del API_TOKENS[token]
        return None
    return token_data['user_id']

def require_auth(f):
    """Decorator to require authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        if auth_header.startswith('Bearer '):
            token = auth_header[7:]
            user_id = validate_token(token)
            if user_id:
                g.user_id = user_id
                return f(*args, **kwargs)
        
        # Allow Firebase token validation (simple check for demo)
        firebase_token = request.headers.get('X-Firebase-Token', '')
        if firebase_token:
            g.user_id = firebase_token[:20]  # Use prefix as user ID for demo
            return f(*args, **kwargs)
        
        return jsonify({'success': False, 'error': 'Unauthorized. Please provide valid token.'}), 401
    return decorated_function

def validate_request_data(required_fields):
    """Decorator to validate request data."""
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            data = request.get_json()
            if not data:
                return jsonify({'success': False, 'error': 'No data provided'}), 400
            
            missing_fields = [field for field in required_fields if field not in data]
            if missing_fields:
                return jsonify({
                    'success': False, 
                    'error': f'Missing required fields: {", ".join(missing_fields)}'
                }), 400
            
            return f(*args, **kwargs)
        return wrapper
    return decorator

# =============================================================================
# LOAD MODEL ARTIFACTS
# =============================================================================

def load_model_artifacts():
    """Load all model artifacts from disk."""
    artifacts = {}

    try:
        # Load model
        model_path = os.path.join(MODELS_DIR, 'fraud_model.pkl')
        if os.path.exists(model_path):
            try:
                artifacts['model'] = joblib.load(model_path)
                print(f"✅ Model loaded from {model_path}")
            except Exception as e:
                print(f"⚠️ Could not load model (pickle error): {e}")
                artifacts['model'] = None
        else:
            print(f"⚠️ Model file not found: {model_path}")
            artifacts['model'] = None

        # Load scaler
        scaler_path = os.path.join(MODELS_DIR, 'scaler.pkl')
        if os.path.exists(scaler_path):
            try:
                artifacts['scaler'] = joblib.load(scaler_path)
                print(f"✅ Scaler loaded from {scaler_path}")
            except Exception as e:
                print(f"⚠️ Could not load scaler: {e}")
                artifacts['scaler'] = None
        else:
            print(f"⚠️ Scaler file not found: {scaler_path}")
            artifacts['scaler'] = None

        # Load feature names
        feature_path = os.path.join(MODELS_DIR, 'feature_names.pkl')
        if os.path.exists(feature_path):
            try:
                artifacts['feature_names'] = joblib.load(feature_path)
                print(f"✅ Feature names loaded from {feature_path}")
                print(f"   Total features: {len(artifacts['feature_names'])}")
            except Exception as e:
                print(f"⚠️ Could not load feature names: {e}")
                artifacts['feature_names'] = None
        else:
            print(f"⚠️ Feature names file not found: {feature_path}")
            artifacts['feature_names'] = None

        # Load label encoders
        encoder_path = os.path.join(MODELS_DIR, 'label_encoders.pkl')
        if os.path.exists(encoder_path):
            try:
                artifacts['label_encoders'] = joblib.load(encoder_path)
                print(f"✅ Label encoders loaded from {encoder_path}")
            except Exception as e:
                artifacts['label_encoders'] = {}
                print(f"⚠️ Label encoders not loaded: {e}")
        else:
            artifacts['label_encoders'] = {}
            print(f"⚠️ Label encoders not found, using empty dict")

        # Load profile statistics
        stats_path = os.path.join(MODELS_DIR, 'profile_stats.pkl')
        if os.path.exists(stats_path):
            try:
                profile_stats = joblib.load(stats_path)
                artifacts['sender_stats'] = profile_stats.get('sender_stats')
                artifacts['receiver_stats'] = profile_stats.get('receiver_stats')
                print(f"✅ Profile statistics loaded from {stats_path}")
            except Exception as e:
                print(f"⚠️ Profile stats not loaded: {e}")
        else:
            print(f"⚠️ Profile stats not found: {stats_path}")

        # Load metadata
        metadata_path = os.path.join(MODELS_DIR, 'model_metadata.json')
        if os.path.exists(metadata_path):
            try:
                with open(metadata_path, 'r') as f:
                    artifacts['metadata'] = json.load(f)
                print(f"✅ Metadata loaded from {metadata_path}")
            except Exception as e:
                print(f"⚠️ Metadata not loaded: {e}")
        else:
            print(f"⚠️ Metadata file not found: {metadata_path}")

        # Return artifacts even if model failed to load - we can use rule-based
        if artifacts['model'] is None:
            print("⚠️ Running in RULE-BASED mode (no ML model)")
        else:
            print("✅ All model artifacts loaded successfully!")
        return artifacts

    except Exception as e:
        print(f"❌ Error loading model artifacts: {str(e)}")
        import traceback
        traceback.print_exc()
        return {'model': None, 'scaler': None, 'feature_names': None, 'label_encoders': {}}

# Load artifacts
print("\n" + "="*60)
print("🔄 LOADING MODEL ARTIFACTS")
print("="*60)

ARTIFACTS = load_model_artifacts()

if ARTIFACTS is None:
    print("\n⚠️ WARNING: Running without loaded model!")
    print("   Please run the training pipeline first:")
    print("   python notebooks/fraud_detection_pipeline.py")


# =============================================================================
# RISK ENGINE CLASS
# =============================================================================

class RiskEngine:
    """
    Risk scoring engine that converts model probabilities to risk levels
    and generates explanations.
    """

    def __init__(self, model, scaler, feature_names, label_encoders=None):
        self.model = model
        self.scaler = scaler
        self.feature_names = feature_names
        self.label_encoders = label_encoders or {}

    def get_risk_level(self, probability):
        """
        Convert probability to risk level.
        - 0-0.3: LOW
        - 0.3-0.7: MEDIUM
        - 0.7-1: HIGH
        """
        if probability < 0.3:
            return 'LOW', 'allow'
        elif probability < 0.7:
            return 'MEDIUM', 'otp_verification'
        else:
            return 'HIGH', 'block'

    def encode_categorical(self, data):
        """Encode categorical values using stored label encoders."""
        encoded_data = data.copy()

        for col, encoder in self.label_encoders.items():
            if col in encoded_data:
                try:
                    val = str(encoded_data[col])
                    if val in encoder.classes_:
                        encoded_data[col] = encoder.transform([val])[0]
                    else:
                        # Unknown category, use default (0)
                        encoded_data[col] = 0
                except Exception as e:
                    print(f"Warning: Could not encode {col}: {e}")
                    encoded_data[col] = 0

        return encoded_data

    def generate_explanation(self, features, feature_values):
        """
        Generate human-readable explanation for fraud prediction.
        """
        explanations = []

        # High-risk indicators
        if 'sudden_spike_flag' in features and feature_values[features.index('sudden_spike_flag')] > 0:
            explanations.append("sudden spike in transaction amount")

        if 'unusual_amount_flag' in features and feature_values[features.index('unusual_amount_flag')] > 0:
            explanations.append("unusual transaction amount")

        if 'large_amount_flag' in features and feature_values[features.index('large_amount_flag')] > 0:
            explanations.append("large transaction amount")

        if 'sender_is_new' in features and feature_values[features.index('sender_is_new')] > 0:
            explanations.append("new sender account")

        if 'receiver_is_new' in features and feature_values[features.index('receiver_is_new')] > 0:
            explanations.append("new receiver account")

        if 'is_night' in features and feature_values[features.index('is_night')] > 0:
            explanations.append("transaction during night hours")

        if 'sender_zero_balance_after' in features and feature_values[features.index('sender_zero_balance_after')] > 0:
            explanations.append("sender balance depleted after transaction")

        if 'receiver_risk_score' in features:
            risk_score = feature_values[features.index('receiver_risk_score')]
            if risk_score > 0.5:
                explanations.append(f"high-risk receiver (score: {risk_score:.2f})")

        if 'transaction_type_risk' in features:
            type_risk = feature_values[features.index('transaction_type_risk')]
            if type_risk > 0.1:
                explanations.append("high-risk transaction type")

        if 'amount_to_sender_old_balance_ratio' in features:
            ratio = feature_values[features.index('amount_to_sender_old_balance_ratio')]
            if ratio > 0.9:
                explanations.append("transaction consumes most of sender balance")
        
        # Account draining detection
        if 'account_draining_flag' in features:
            idx = features.index('account_draining_flag')
            if feature_values[idx] > 0:
                explanations.append("CRITICAL: Account draining detected - sending 80%+ of balance")
        
        if 'high_depletion_flag' in features:
            idx = features.index('high_depletion_flag')
            if feature_values[idx] > 0:
                explanations.append("HIGH RISK: More than 50% of balance being transferred")
        
        # Velocity attack detection
        if 'extreme_velocity_flag' in features:
            idx = features.index('extreme_velocity_flag')
            if feature_values[idx] > 0:
                explanations.append("VELOCITY ATTACK: 10+ rapid transactions to same receiver")
        elif 'high_velocity_flag' in features:
            idx = features.index('high_velocity_flag')
            if feature_values[idx] > 0:
                explanations.append("Suspicious: 5+ rapid transactions to same receiver")
        elif 'velocity_flag' in features:
            idx = features.index('velocity_flag')
            if feature_values[idx] > 0:
                explanations.append("Multiple recent transactions to same receiver")
        
        # Cumulative amount detection
        if 'cumulative_critical_flag' in features:
            idx = features.index('cumulative_critical_flag')
            if feature_values[idx] > 0:
                explanations.append("CRITICAL: 80%+ of balance sent to same receiver today")
        elif 'cumulative_high_flag' in features:
            idx = features.index('cumulative_high_flag')
            if feature_values[idx] > 0:
                explanations.append("WARNING: 50%+ of balance sent to same receiver today")
        
        # Large amount detection
        if 'very_large_amount_flag' in features:
            idx = features.index('very_large_amount_flag')
            if feature_values[idx] > 0:
                explanations.append("Very large transaction amount (>$50,000)")
        elif 'large_amount_flag' in features:
            idx = features.index('large_amount_flag')
            if feature_values[idx] > 0:
                explanations.append("Large transaction amount (>$10,000)")

        # If no specific explanations found, use generic message
        if not explanations:
            return "Transaction pattern analysis indicates baseline risk level"

        return "High fraud risk due to: " + ", ".join(explanations)

    def compute_engineered_features(self, data):
        """Compute all engineered features from raw input."""
        features = data.copy()

        # Transaction features
        features['amount_log'] = np.log1p(features.get('transaction_amount', 0))
        features['sender_balance_change'] = features.get('sender_old_balance', 0) - features.get('sender_new_balance', 0)
        features['receiver_balance_change'] = features.get('receiver_new_balance', 0) - features.get('receiver_old_balance', 0)
        features['amount_to_sender_old_balance_ratio'] = features.get('transaction_amount', 0) / (features.get('sender_old_balance', 0) + 1)
        features['amount_to_receiver_old_balance_ratio'] = features.get('transaction_amount', 0) / (features.get('receiver_old_balance', 0) + 1)
        features['sender_zero_balance_after'] = 1 if features.get('sender_new_balance', 0) == 0 else 0
        features['receiver_zero_balance_before'] = 1 if features.get('receiver_old_balance', 0) == 0 else 0
        features['is_exact_withdrawal'] = 1 if abs(features.get('sender_balance_change', 0) - features.get('transaction_amount', 0)) < 0.01 else 0

        # Time features
        step = features.get('step', 0)
        features['hour'] = step % 24
        features['day'] = step // 24
        features['is_night'] = 1 if 0 <= features['hour'] < 6 else 0
        features['is_morning'] = 1 if 6 <= features['hour'] < 12 else 0
        features['is_afternoon'] = 1 if 12 <= features['hour'] < 18 else 0
        features['is_evening'] = 1 if 18 <= features['hour'] < 24 else 0
        features['is_weekend'] = 1 if features['day'] % 7 >= 5 else 0

        # Sender/Receiver stats from historical data
        sender_stats = ARTIFACTS.get('sender_stats')
        receiver_stats = ARTIFACTS.get('receiver_stats')

        sender_id = features.get('sender_id')
        receiver_id = features.get('receiver_id')

        # Default values for new senders/receivers
        features['sender_total_txns'] = 1
        features['sender_avg_amount'] = features.get('transaction_amount', 0)
        features['sender_std_amount'] = 0
        features['sender_total_amount'] = features.get('transaction_amount', 0)
        features['sender_max_amount'] = features.get('transaction_amount', 0)
        features['sender_unique_receivers'] = 1
        features['sender_fraud_count'] = 0
        features['sender_fraud_rate'] = 0.0
        features['sender_is_new'] = 1

        features['receiver_total_txns'] = 1
        features['receiver_avg_amount'] = features.get('transaction_amount', 0)
        features['receiver_std_amount'] = 0
        features['receiver_total_amount'] = features.get('transaction_amount', 0)
        features['receiver_max_amount'] = features.get('transaction_amount', 0)
        features['receiver_unique_senders'] = 1
        features['receiver_fraud_count'] = 0
        features['receiver_fraud_rate'] = 0.0
        features['receiver_is_new'] = 1

        # Update with historical stats if available
        if sender_stats is not None and sender_id is not None:
            sender_row = sender_stats[sender_stats['sender_id'] == sender_id]
            if len(sender_row) > 0:
                features['sender_total_txns'] = sender_row['sender_total_txns'].values[0] + 1
                features['sender_avg_amount'] = sender_row['sender_avg_amount'].values[0]
                features['sender_std_amount'] = sender_row['sender_std_amount'].values[0]
                features['sender_unique_receivers'] = sender_row['sender_unique_receivers'].values[0]
                features['sender_fraud_rate'] = sender_row['sender_fraud_rate'].values[0]
                features['sender_is_new'] = 0 if features['sender_total_txns'] > 2 else 1

        if receiver_stats is not None and receiver_id is not None:
            receiver_row = receiver_stats[receiver_stats['receiver_id'] == receiver_id]
            if len(receiver_row) > 0:
                features['receiver_total_txns'] = receiver_row['receiver_total_txns'].values[0] + 1
                features['receiver_avg_amount'] = receiver_row['receiver_avg_amount'].values[0]
                features['receiver_std_amount'] = receiver_row['receiver_std_amount'].values[0]
                features['receiver_unique_senders'] = receiver_row['receiver_unique_senders'].values[0]
                features['receiver_fraud_rate'] = receiver_row['receiver_fraud_rate'].values[0]
                features['receiver_is_new'] = 0 if features['receiver_total_txns'] > 2 else 1

        # Behavior features
        txn_amount = features.get('transaction_amount', 0)
        features['amount_above_sender_avg'] = 1 if txn_amount > features['sender_avg_amount'] else 0
        features['amount_above_receiver_avg'] = 1 if txn_amount > features['receiver_avg_amount'] else 0
        features['sudden_spike_flag'] = 1 if txn_amount > 3 * features['sender_avg_amount'] else 0
        features['unusual_amount_flag'] = 1 if txn_amount > (features['sender_avg_amount'] + 2 * features['sender_std_amount']) else 0

        # Large amount flag (using a threshold based on typical transaction size)
        features['large_amount_flag'] = 1 if txn_amount > 10000 else 0
        
        # Very large amount flag (critical threshold)
        features['very_large_amount_flag'] = 1 if txn_amount > 50000 else 0
        
        # Account draining detection (sending most/all of balance)
        sender_old_balance = features.get('sender_old_balance', 0)
        if sender_old_balance > 0:
            balance_depletion_ratio = txn_amount / sender_old_balance
            features['account_draining_flag'] = 1 if balance_depletion_ratio > 0.8 else 0
            features['high_depletion_flag'] = 1 if balance_depletion_ratio > 0.5 else 0
        else:
            features['account_draining_flag'] = 0
            features['high_depletion_flag'] = 0
        
        # Velocity features from frontend (real-time transaction patterns)
        transaction_count = features.get('transaction_count', 0)
        total_amount_to_receiver = features.get('total_amount_to_receiver', 0)
        
        # Rapid successive transactions to same receiver
        features['velocity_flag'] = 1 if transaction_count >= 3 else 0
        features['high_velocity_flag'] = 1 if transaction_count >= 5 else 0
        features['extreme_velocity_flag'] = 1 if transaction_count >= 10 else 0
        
        # Cumulative amount to same receiver (potential money laundering)
        if sender_old_balance > 0:
            cumulative_ratio = total_amount_to_receiver / sender_old_balance
            features['cumulative_high_flag'] = 1 if cumulative_ratio > 0.5 else 0
            features['cumulative_critical_flag'] = 1 if cumulative_ratio > 0.8 else 0
        else:
            features['cumulative_high_flag'] = 0
            features['cumulative_critical_flag'] = 0

        # Transaction type risk
        type_risk_map = {0: 0.001, 1: 0.05, 2: 0.01, 3: 0.15, 4: 0.08}  # Based on typical fraud rates
        txn_type = features.get('transaction_type', 0)
        features['transaction_type_risk'] = type_risk_map.get(txn_type, 0.01)

        # Ratios
        features['sender_receiver_txn_ratio'] = features['sender_total_txns'] / (features['receiver_total_txns'] + 1)
        features['sender_receiver_amount_ratio'] = features['sender_avg_amount'] / (features['receiver_avg_amount'] + 1)

        # Risk scores
        features['receiver_risk_score'] = (
            features['receiver_fraud_rate'] * 0.4 +
            (1 / (features['receiver_total_txns'] + 1)) * 0.2 +
            (1 if features['receiver_unique_senders'] == 1 else 0) * 0.2 +
            features['receiver_zero_balance_before'] * 0.2
        )

        features['sender_risk_score'] = (
            features['sender_fraud_rate'] * 0.5 +
            (1 / (features['sender_total_txns'] + 1)) * 0.3 +
            features['sender_zero_balance_after'] * 0.2
        )

        features['transaction_risk_score'] = (
            features['transaction_type_risk'] * 0.15 +
            features['sudden_spike_flag'] * 0.15 +
            features['unusual_amount_flag'] * 0.15 +
            features['large_amount_flag'] * 0.10 +
            features['very_large_amount_flag'] * 0.25 +
            features['account_draining_flag'] * 0.30 +
            features['high_depletion_flag'] * 0.15 +
            features['velocity_flag'] * 0.10 +
            features['high_velocity_flag'] * 0.20 +
            features['extreme_velocity_flag'] * 0.35 +
            features['cumulative_high_flag'] * 0.20 +
            features['cumulative_critical_flag'] * 0.30 +
            features['is_night'] * 0.05 +
            features['sender_is_new'] * 0.05
        )

        return features

    def predict(self, transaction_data):
        """Main prediction function with improved small amount handling."""
        try:
            # Get transaction amount for special handling
            amount = transaction_data.get('transaction_amount', 0)
            
            # Compute all engineered features
            features = self.compute_engineered_features(transaction_data)

            # Encode categorical variables
            features = self.encode_categorical(features)

            # Extract features in correct order
            feature_values = []
            for f in self.feature_names:
                val = features.get(f, 0)
                # Ensure numeric
                try:
                    feature_values.append(float(val))
                except:
                    feature_values.append(0.0)

            feature_array = np.array(feature_values).reshape(1, -1)

            # Scale features
            feature_scaled = self.scaler.transform(feature_array)

            # Predict using ML model (base probability)
            ml_probability = self.model.predict_proba(feature_scaled)[0][1]
            
            # Calculate rule-based probability using our new fraud detection features
            rule_score = features.get('transaction_risk_score', 0)
            
            # Critical pattern detection - but be smarter about small amounts
            critical_flags = [
                features.get('account_draining_flag', 0),
                features.get('extreme_velocity_flag', 0),
                features.get('cumulative_critical_flag', 0)
            ]
            
            high_flags = [
                features.get('high_velocity_flag', 0),
                features.get('cumulative_high_flag', 0),
                features.get('very_large_amount_flag', 0),
                features.get('high_depletion_flag', 0)
            ]
            
            # Calculate rule-based probability (0-1 scale) - ADAPTIVE BASED ON RISK
            if amount < 1000:
                # Small amounts: lenient by default, but strict if red flags
                if any(critical_flags):
                    rule_probability = 0.85  # High for critical patterns even on small amounts
                elif sum(high_flags) >= 2:
                    rule_probability = 0.70  # Multiple red flags = significant risk
                elif any(high_flags):
                    rule_probability = 0.50  # Single red flag = moderate risk
                else:
                    # Small amounts should have very low risk by default
                    rule_probability = min(rule_score * 0.3, 0.2)
            elif amount < 10000:
                # Medium amounts: moderate caution
                if any(critical_flags):
                    rule_probability = 0.90  # Critical patterns = very high risk
                elif sum(high_flags) >= 2:
                    rule_probability = 0.80  # Multiple red flags = high risk
                elif any(high_flags):
                    rule_probability = 0.60  # Single red flag = moderate-high risk
                else:
                    rule_probability = min(rule_score * 1.0, 0.5)
            else:
                # Large amounts: strict
                if any(critical_flags):
                    rule_probability = 0.95  # Critical + large amount = block
                elif sum(high_flags) >= 2:
                    rule_probability = 0.90  # Multiple flags + large = very high
                elif any(high_flags):
                    rule_probability = 0.75  # Single flag + large = high
                else:
                    rule_probability = min(rule_score * 1.5, 0.70)
            
            # Combine ML and rule-based: SMART COMBINATION
            # If critical patterns exist, use MAX (don't let ML dilute the risk)
            # Otherwise, use weighted average favoring ML for small amounts
            if any(critical_flags):
                # Critical patterns detected: use MAXIMUM (never dilute critical alerts)
                probability = max(ml_probability, rule_probability)
            elif amount < 1000:
                # Small amounts with no critical flags: weighted average favoring ML
                probability = (ml_probability * 0.7) + (rule_probability * 0.3)
            elif amount < 10000:
                # Medium amounts: balanced approach
                probability = max(ml_probability, rule_probability * 0.9)
            else:
                # Large amounts: use MAXIMUM (conservative)
                probability = max(ml_probability, rule_probability)
            
            # Log for debugging
            print(f"[FRAUD DETECTION] ML: {ml_probability:.3f}, Rule: {rule_probability:.3f}, Final: {probability:.3f}")
            print(f"[FRAUD DETECTION] Flags - Draining: {features.get('account_draining_flag',0)}, "
                  f"Velocity: {features.get('extreme_velocity_flag',0)}/{features.get('high_velocity_flag',0)}, "
                  f"Cumulative: {features.get('cumulative_critical_flag',0)}/{features.get('cumulative_high_flag',0)}, "
                  f"Large: {features.get('very_large_amount_flag',0)}")
            
            prediction = 1 if probability > 0.5 else 0

            # Get risk level
            risk_level, action = self.get_risk_level(probability)

            # Generate explanation
            explanation = self.generate_explanation(self.feature_names, feature_values)

            return {
                'success': True,
                'fraud_probability': float(probability),
                'prediction': int(prediction),
                'risk_level': risk_level,
                'recommended_action': action,
                'explanation': explanation,
                'feature_values': {k: float(v) for k, v in zip(self.feature_names, feature_values)}
            }

        except Exception as e:
            import traceback
            traceback.print_exc()
            return {
                'success': False,
                'error': str(e)
            }


# =============================================================================
# RULE-BASED PREDICTION (Fallback when ML model not available)
# =============================================================================

def rule_based_predict(transaction_data, receiver_profile, feedback_summary):
    """
    Simple rule-based fraud prediction when ML model is not available.
    More conservative than ML - only flags truly suspicious patterns.
    """
    amount = transaction_data.get('transaction_amount', 0)
    sender_old_balance = transaction_data.get('sender_old_balance', 0)
    sender_new_balance = transaction_data.get('sender_new_balance', 0)
    receiver_id = transaction_data.get('receiver_id', '')
    transaction_type = transaction_data.get('transaction_type', 'transfer')
    
    # Start with very low base probability
    fraud_probability = 0.05  # 5% baseline - most transactions are safe
    risk_level = 'LOW'
    decision = 'allow'
    reasons = ['Rule-based analysis: No major risk factors detected']
    explanation = 'Transaction appears safe based on rule-based analysis.'
    
    # 1. SMALL AMOUNTS (< 1000) - Almost never fraudulent unless other red flags
    if amount < 1000:
        fraud_probability = 0.02
        risk_level = 'LOW'
        decision = 'allow'
        reasons = ['Small amount - very low risk']
        explanation = 'Small transaction amount indicates low fraud risk.'
    
    # 2. MEDIUM AMOUNTS (1000 - 10000) - Slightly higher risk
    elif amount < 10000:
        fraud_probability = 0.15
        risk_level = 'LOW'
        decision = 'allow'
        reasons = ['Moderate amount - standard risk level']
    
    # 3. LARGE AMOUNTS (10000 - 50000) - Higher risk, require OTP
    elif amount < 50000:
        fraud_probability = 0.35
        risk_level = 'MEDIUM'
        decision = 'otp'
        reasons = ['Large transaction amount - OTP verification recommended']
        explanation = 'Large transaction requires additional verification.'
    
    # 4. VERY LARGE AMOUNTS (>= 50000) - High risk
    else:
        fraud_probability = 0.65
        risk_level = 'HIGH'
        decision = 'otp'  # Changed from 'block' to 'otp' for better UX
        reasons = ['Very large transaction amount - additional verification required']
        explanation = 'Very large transaction requires OTP verification.'
    
    # 5. Check receiver fraud reports
    scam_reports = feedback_summary.get('scam_reports', 0)
    scam_ratio = feedback_summary.get('scam_ratio', 0)
    
    if scam_reports >= 5 and scam_ratio > 0.5:
        # Receiver has many scam reports - this is a real red flag
        fraud_probability = max(fraud_probability, 0.85)
        risk_level = 'HIGH'
        decision = 'otp'
        reasons.append(f'Receiver has {scam_reports} fraud reports')
        explanation = f'Receiver flagged by {scam_reports} users as potential scammer.'
    elif scam_reports >= 2:
        # Some reports - moderate concern
        fraud_probability = max(fraud_probability, 0.45)
        if risk_level == 'LOW':
            risk_level = 'MEDIUM'
            decision = 'otp' if decision == 'allow' else decision
        reasons.append(f'Receiver has {scam_reports} fraud reports')
    
    # 6. Account draining detection (sending almost all balance)
    if sender_old_balance > 0 and amount > sender_old_balance * 0.9:
        fraud_probability = max(fraud_probability, 0.55)
        risk_level = 'HIGH'
        decision = 'otp'
        reasons.append('Account draining detected - sending most of your balance')
        explanation = 'You are sending most of your account balance. Please verify this is intended.'
    
    # 7. New receiver with large amount
    receiver_txn_count = receiver_profile.get('total_transactions', 0)
    if receiver_txn_count == 0 and amount > 5000:
        fraud_probability = max(fraud_probability, 0.40)
        if risk_level == 'LOW':
            risk_level = 'MEDIUM'
            decision = 'otp' if decision == 'allow' else decision
        reasons.append('New receiver with large amount')
    
    # Ensure decision aligns with risk level
    if fraud_probability >= 0.7 and decision not in ['block', 'otp']:
        decision = 'otp'
    elif fraud_probability >= 0.5 and decision == 'allow':
        decision = 'otp'
    
    return {
        'fraud_probability': fraud_probability,
        'risk_level': risk_level,
        'decision': decision,
        'reasons': reasons,
        'explanation': explanation
    }


# Initialize risk engine (works with or without ML model)
try:
    risk_engine = RiskEngine(
        model=ARTIFACTS.get('model') if ARTIFACTS else None,
        scaler=ARTIFACTS.get('scaler') if ARTIFACTS else None,
        feature_names=ARTIFACTS.get('feature_names') if ARTIFACTS else [],
        label_encoders=ARTIFACTS.get('label_encoders', {}) if ARTIFACTS else {}
    )
    print("✅ Risk Engine initialized")
except Exception as e:
    print(f"⚠️ Risk Engine initialization failed: {e}")
    risk_engine = None


# =============================================================================
# BLACKLIST & RECEIVER PROFILE SYSTEM
# =============================================================================

def load_blacklist():
    """Load blacklisted IDs from file."""
    if os.path.exists(BLACKLIST_FILE):
        try:
            with open(BLACKLIST_FILE, 'r') as f:
                return json.load(f)
        except:
            return {'receivers': [], 'senders': [], 'reported_fraud': []}
    return {'receivers': [], 'senders': [], 'reported_fraud': []}

def save_blacklist(blacklist):
    """Save blacklist to file."""
    with open(BLACKLIST_FILE, 'w') as f:
        json.dump(blacklist, f, indent=2)

def is_blacklisted(entity_id, entity_type='receiver'):
    """Check if an entity is blacklisted."""
    blacklist = load_blacklist()
    entity_id = str(entity_id).lower().strip()
    
    receivers = [r.lower().strip() for r in blacklist.get('receivers', [])]
    senders = [s.lower().strip() for s in blacklist.get('senders', [])]
    
    print(f"[Blacklist Check] {entity_type}: {entity_id}")
    print(f"[Blacklist Check] Receivers in list: {receivers}")
    print(f"[Blacklist Check] Senders in list: {senders}")
    
    # Check explicit blacklist
    if entity_type == 'receiver' and entity_id in receivers:
        print(f"🚫 BLACKLISTED: Receiver {entity_id} is blocked!")
        return True
    if entity_type == 'sender' and entity_id in senders:
        print(f"🚫 BLACKLISTED: Sender {entity_id} is blocked!")
        return True
    
    print(f"✅ Not blacklisted: {entity_id}")
    return False
    
    # Check reported fraud
    reported = blacklist.get('reported_fraud', [])
    for report in reported:
        if report.get('receiver_id', '').lower() == entity_id:
            return True
    
    return False

def add_to_blacklist(entity_id, reason='fraud_report', entity_type='receiver'):
    """Add an entity to the blacklist."""
    blacklist = load_blacklist()
    entity_id = str(entity_id).lower().strip()  # Normalize to lowercase
    
    entry = {
        'id': entity_id,
        'receiver_id': entity_id,  # Add this for is_blacklisted check
        'added_at': datetime.now().isoformat(),
        'reason': reason
    }
    
    if entity_type == 'receiver':
        # Check if already in blacklist (case-insensitive)
        existing = [r.lower() for r in blacklist['receivers']]
        if entity_id not in existing:
            blacklist['receivers'].append(entity_id)
            blacklist['reported_fraud'].append(entry)
            print(f"🚫 Added to blacklist: {entity_id} (reason: {reason})")
    elif entity_type == 'sender':
        existing = [s.lower() for s in blacklist['senders']]
        if entity_id not in existing:
            blacklist['senders'].append(entity_id)
    
    save_blacklist(blacklist)
    return True

def load_receiver_profiles():
    """Load receiver profiles from file."""
    if os.path.exists(RECEIVER_PROFILES_FILE):
        try:
            with open(RECEIVER_PROFILES_FILE, 'r') as f:
                return json.load(f)
        except:
            return {}
    return {}

def save_receiver_profiles(profiles):
    """Save receiver profiles to file."""
    with open(RECEIVER_PROFILES_FILE, 'w') as f:
        json.dump(profiles, f, indent=2)

def get_receiver_profile(receiver_id):
    """Get or create receiver profile."""
    profiles = load_receiver_profiles()
    receiver_id = str(receiver_id)
    
    if receiver_id not in profiles:
        profiles[receiver_id] = {
            'total_transactions': 0,
            'unique_senders': [],
            'avg_amount': 0,
            'total_amount': 0,
            'fraud_reports': 0,
            'first_seen': datetime.now().isoformat(),
            'last_transaction': None,
            'risk_score': 0.5  # Default neutral score
        }
        save_receiver_profiles(profiles)
    
    return profiles[receiver_id]

def update_receiver_profile(receiver_id, transaction_data):
    """Update receiver profile after a transaction."""
    profiles = load_receiver_profiles()
    receiver_id = str(receiver_id)
    
    if receiver_id not in profiles:
        profiles[receiver_id] = {
            'total_transactions': 0,
            'unique_senders': [],
            'avg_amount': 0,
            'total_amount': 0,
            'fraud_reports': 0,
            'first_seen': datetime.now().isoformat(),
            'last_transaction': None,
            'risk_score': 0.5
        }
    
    profile = profiles[receiver_id]
    
    # Update stats
    profile['total_transactions'] += 1
    profile['total_amount'] += transaction_data.get('amount', 0)
    profile['avg_amount'] = profile['total_amount'] / profile['total_transactions']
    profile['last_transaction'] = datetime.now().isoformat()
    
    # Track unique senders
    sender = transaction_data.get('sender_id')
    if sender and sender not in profile['unique_senders']:
        profile['unique_senders'].append(sender)
    
    # Calculate risk score
    # More unique senders = higher risk (money mule indicator)
    # More transactions = lower risk (established account)
    sender_count = len(profile['unique_senders'])
    txn_count = profile['total_transactions']
    
    risk_factors = 0
    if sender_count > 5:  # Many different senders (potential money mule)
        risk_factors += 0.3
    if sender_count > 10:
        risk_factors += 0.2
    if txn_count < 3:  # New account
        risk_factors += 0.2
    if profile['fraud_reports'] > 0:
        risk_factors += min(profile['fraud_reports'] * 0.3, 0.6)
    
    profile['risk_score'] = min(0.95, max(0.05, 0.3 + risk_factors))
    
    profiles[receiver_id] = profile
    save_receiver_profiles(profiles)
    
    return profile

def log_transaction(transaction_data):
    """Log completed transaction."""
    transactions = []
    if os.path.exists(TRANSACTION_LOG_FILE):
        try:
            with open(TRANSACTION_LOG_FILE, 'r') as f:
                transactions = json.load(f)
        except:
            transactions = []
    
    transactions.append({
        **transaction_data,
        'logged_at': datetime.now().isoformat()
    })
    
    with open(TRANSACTION_LOG_FILE, 'w') as f:
        json.dump(transactions, f, indent=2)


# =============================================================================
# FEEDBACK LEARNING SYSTEM
# =============================================================================

def load_feedback():
    """Load all feedback data."""
    if os.path.exists(FEEDBACK_FILE):
        try:
            with open(FEEDBACK_FILE, 'r') as f:
                return json.load(f)
        except:
            return []
    return []

def save_feedback(feedback_data):
    """Save feedback data."""
    with open(FEEDBACK_FILE, 'w') as f:
        json.dump(feedback_data, f, indent=2)

def submit_feedback(transaction_id, receiver_id, feedback_type, user_id=None, notes=None):
    """Submit user feedback for a transaction.
    
    Args:
        transaction_id: ID of the transaction
        receiver_id: ID of the receiver
        feedback_type: 'safe' or 'scam'
        user_id: ID of the user submitting feedback
        notes: Optional notes
    
    Returns:
        dict: Result of feedback submission
    """
    feedback_list = load_feedback()
    
    feedback_entry = {
        'feedback_id': secrets.token_hex(16),
        'transaction_id': transaction_id,
        'receiver_id': receiver_id,
        'feedback_type': feedback_type,
        'user_id': user_id,
        'notes': notes,
        'timestamp': datetime.now().isoformat()
    }
    
    feedback_list.append(feedback_entry)
    save_feedback(feedback_list)
    
    # Update receiver profile based on feedback
    profiles = load_receiver_profiles()
    receiver_id = str(receiver_id)
    
    if receiver_id not in profiles:
        profiles[receiver_id] = {
            'total_transactions': 0,
            'unique_senders': [],
            'avg_amount': 0,
            'total_amount': 0,
            'fraud_reports': 0,
            'feedback_score': 0,
            'first_seen': datetime.now().isoformat(),
            'last_transaction': None,
            'risk_score': 0.5
        }
    
    profile = profiles[receiver_id]
    
    # Count feedback for this receiver
    receiver_feedback = [f for f in feedback_list if f['receiver_id'] == receiver_id]
    scam_count = sum(1 for f in receiver_feedback if f['feedback_type'] == 'scam')
    safe_count = sum(1 for f in receiver_feedback if f['feedback_type'] == 'safe')
    total_feedback = len(receiver_feedback)
    
    # Update profile
    profile['fraud_reports'] = scam_count
    profile['feedback_score'] = safe_count - scam_count  # Positive = more safe feedback
    
    # AUTO-BLACKLIST: If scam reports exceed threshold (5)
    auto_blacklisted = False
    if scam_count >= 5:
        blacklist = load_blacklist()
        if receiver_id not in blacklist['receivers']:
            add_to_blacklist(receiver_id, reason='auto_blacklist: multiple fraud reports', entity_type='receiver')
            auto_blacklisted = True
            print(f"🚫 AUTO-BLACKLISTED: {receiver_id} ({scam_count} scam reports)")
    
    # Recalculate risk score based on feedback
    if total_feedback > 0:
        scam_ratio = scam_count / total_feedback
        feedback_risk = scam_ratio * 0.5  # Up to 0.5 risk from feedback
        profile['risk_score'] = min(0.95, max(0.1, 0.3 + feedback_risk))
    
    profiles[receiver_id] = profile
    save_receiver_profiles(profiles)
    
    return {
        'success': True,
        'feedback_id': feedback_entry['feedback_id'],
        'scam_count': scam_count,
        'safe_count': safe_count,
        'auto_blacklisted': auto_blacklisted,
        'message': 'Feedback recorded. Our system learns continuously from user feedback.'
    }

def get_receiver_feedback_summary(receiver_id):
    """Get feedback summary for a receiver."""
    feedback_list = load_feedback()
    receiver_feedback = [f for f in feedback_list if f['receiver_id'] == receiver_id]
    
    scam_count = sum(1 for f in receiver_feedback if f['feedback_type'] == 'scam')
    safe_count = sum(1 for f in receiver_feedback if f['feedback_type'] == 'safe')
    
    return {
        'total_feedback': len(receiver_feedback),
        'scam_reports': scam_count,
        'safe_reports': safe_count,
        'scam_ratio': scam_count / len(receiver_feedback) if receiver_feedback else 0
    }


# =============================================================================
# EXPLAINABLE AI - FRAUD REASONS GENERATOR
# =============================================================================

def generate_fraud_reasons(features, probability, risk_level):
    """Generate human-readable reasons for fraud detection.
    
    Args:
        features: Dict of computed features
        probability: Fraud probability (0-1)
        risk_level: 'LOW', 'MEDIUM', 'HIGH', or 'CRITICAL'
    
    Returns:
        list: List of reason strings
    """
    reasons = []
    
    # Critical patterns
    if features.get('account_draining_flag', 0):
        reasons.append("⚠️ Account draining detected - sending 80%+ of balance")
    
    if features.get('extreme_velocity_flag', 0):
        reasons.append("🚨 Extreme transaction velocity - too many transactions in short time")
    
    if features.get('cumulative_critical_flag', 0):
        reasons.append("⚠️ Multiple large transactions totaling critical amount")
    
    if features.get('cumulative_high_flag', 0):
        reasons.append("⚡ High cumulative amount sent recently")
    
    # Amount-based reasons
    amount = features.get('transaction_amount', 0)
    if amount >= 50000:
        reasons.append(f"💰 Very large transaction amount (${amount:,.0f})")
    elif amount >= 10000:
        reasons.append(f"💵 Large transaction amount (${amount:,.0f})")
    
    if features.get('very_large_amount_flag', 0) and amount < 50000:
        reasons.append("📈 Unusually large amount for this sender")
    
    if features.get('sudden_spike_flag', 0):
        reasons.append("📊 Sudden spike in transaction amount")
    
    # Receiver-based reasons
    if features.get('receiver_is_new', 0) or features.get('receiver_total_txns', 0) < 3:
        reasons.append("👤 New receiver - limited transaction history")
    
    if features.get('receiver_fraud_rate', 0) > 0.3:
        reasons.append("🚫 Receiver has high fraud history")
    
    if features.get('receiver_zero_balance_before', 0):
        reasons.append("⚡ Receiver had zero balance before this transaction")
    
    # Sender-based reasons
    if features.get('sender_is_new', 0) or features.get('sender_total_txns', 0) < 5:
        reasons.append("🆕 New sender account")
    
    if features.get('high_velocity_flag', 0):
        reasons.append("⚡ High transaction frequency from sender")
    
    # Time-based
    if features.get('is_night', 0):
        reasons.append("🌙 Transaction during night hours (higher risk period)")
    
    # Receiver risk score
    receiver_risk = features.get('receiver_risk_score', 0)
    if receiver_risk > 0.7:
        reasons.append(f"🔴 Receiver has high risk profile ({receiver_risk:.0%} risk)")
    elif receiver_risk > 0.5:
        reasons.append(f"🟡 Receiver has medium risk profile ({receiver_risk:.0%} risk)")
    
    # If no specific reasons found but still medium/high risk
    if not reasons and probability > 0.5:
        reasons.append("🤖 AI model detected suspicious patterns in transaction data")
    
    if not reasons:
        reasons.append("✅ Transaction appears normal based on available data")
    
    return reasons


# =============================================================================
# API ROUTES
# =============================================================================

@app.route('/')
def index():
    """Root endpoint - API information."""
    return jsonify({
        'message': 'PayGuard - AI-Powered Secure Payment API',
        'version': '2.0.0',
        'status': 'running',
        'features': [
            'Blacklist System',
            'ML Fraud Detection',
            'Receiver Profiling',
            'Real-time Risk Scoring',
            'User Feedback Loop'
        ],
        'endpoints': {
            'POST /predict': 'Fraud prediction for transactions',
            'POST /explain': 'Detailed risk explanation',
            'POST /pay': 'Complete payment with fraud check',
            'POST /complete-payment': 'Finalize payment after OTP',
            'POST /feedback': 'Submit transaction feedback',
            'GET /health': 'Health check',
            'GET /model-info': 'Model information',
            'GET /blacklist': 'View blacklist',
            'GET /receiver-profile/<id>': 'Get receiver profile'
        }
    })


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'model_loaded': ARTIFACTS is not None,
        'timestamp': datetime.now().isoformat()
    })


@app.route('/model-info', methods=['GET'])
def model_info():
    """Get model information."""
    if not ARTIFACTS or 'metadata' not in ARTIFACTS:
        return jsonify({
            'error': 'Model metadata not available'
        }), 404

    metadata = ARTIFACTS['metadata']

    return jsonify({
        'model_name': metadata.get('model_name', 'Unknown'),
        'metrics': metadata.get('metrics', {}),
        'feature_count': metadata.get('feature_count', 0),
        'training_samples': metadata.get('training_samples', 0),
        'fraud_ratio': metadata.get('fraud_ratio', 0),
        'timestamp': metadata.get('timestamp', 'Unknown')
    })


@app.route('/predict', methods=['POST'])
@limiter.limit("10 per minute")
def predict():
    """
    Predict fraud for a transaction with Explainable AI and Blacklist check.

    Request Body (JSON):
    {
        "transaction_id": "txn_12345",
        "sender_id": "user@upi",
        "receiver_id": "receiver@upi",
        "transaction_amount": 1000.0,
        "sender_old_balance": 5000.0,
        "transaction_count": 5,
        "total_amount_to_receiver": 2000.0
    }

    Response:
    {
        "success": true,
        "fraud_probability": 0.85,
        "risk_level": "HIGH",
        "recommended_action": "block",
        "reasons": ["⚠️ Account draining detected...", "💰 Very large amount..."],
        "receiver_profile": {...},
        "is_blacklisted": false,
        "feedback_summary": {...}
    }
    """
    try:
        data = request.get_json()

        if not data:
            return jsonify({
                'success': False,
                'error': 'No data provided'
            }), 400
        
        receiver_id = data.get('receiver_id', '')
        sender_id = data.get('sender_id', '')
        amount = data.get('transaction_amount', 0)
        sender_balance = data.get('sender_old_balance', 0)
        
        print(f"[API /predict] Received: sender={sender_id}, "
              f"receiver={receiver_id}, "
              f"amount={amount}")
        
        # =============================================================
        # 1. BLACKLIST CHECK - Block immediately if blacklisted
        # =============================================================
        if is_blacklisted(receiver_id, 'receiver'):
            print(f"🚫 BLOCKED: Receiver {receiver_id} is blacklisted")
            return jsonify({
                'success': True,
                'fraud_probability': 0.99,
                'risk_level': 'CRITICAL',
                'recommended_action': 'block',
                'is_blacklisted': True,
                'reasons': ['🚫 This account is marked as SCAM in our blacklist'],
                'explanation': 'Transaction blocked - receiver is blacklisted due to fraud reports.',
                'receiver_profile': None,
                'feedback_summary': None
            }), 200
        
        # Check sender blacklist too
        if is_blacklisted(sender_id, 'sender'):
            print(f"🚫 BLOCKED: Sender {sender_id} is blacklisted")
            return jsonify({
                'success': True,
                'fraud_probability': 0.99,
                'risk_level': 'CRITICAL',
                'recommended_action': 'block',
                'is_blacklisted': True,
                'reasons': ['🚫 Your account is restricted due to suspicious activity'],
                'explanation': 'Transaction blocked - sender account is blacklisted.',
                'receiver_profile': None,
                'feedback_summary': None
            }), 200
        
        # =============================================================
        # 2. Get Receiver Profile for Enhanced Detection
        # =============================================================
        receiver_profile = get_receiver_profile(receiver_id)
        feedback_summary = get_receiver_feedback_summary(receiver_id)
        
        # Add receiver profile data to features
        data['receiver_total_txns'] = receiver_profile.get('total_transactions', 0)
        data['receiver_fraud_rate'] = min(1.0, feedback_summary.get('scam_ratio', 0))
        data['receiver_unique_senders'] = len(receiver_profile.get('unique_senders', []))
        data['receiver_risk_score'] = receiver_profile.get('risk_score', 0.5)
        
        # =============================================================
        # 3. Make Prediction (ML if available, otherwise rule-based)
        # =============================================================
        if risk_engine:
            # Use ML model
            result = risk_engine.predict(data)
        else:
            # Use rule-based prediction
            result = rule_based_predict(data, receiver_profile, feedback_summary)
        
        # =============================================================
        # 4. Apply Rule-Based Overrides for Critical Patterns
        # =============================================================
        if amount >= 50000:
            print(f"[OVERRIDE] Large amount detected: ${amount} >= 50000")
            result['fraud_probability'] = 0.92
            result['risk_level'] = 'HIGH'
            result['recommended_action'] = 'block'
            result['explanation'] = f"CRITICAL: Very large transaction amount (${amount:,.0f})"
        elif amount >= 10000:
            print(f"[OVERRIDE] Medium amount detected: ${amount} >= 10000")
            if result['fraud_probability'] < 0.65:
                result['fraud_probability'] = 0.65
                result['risk_level'] = 'MEDIUM'
                result['recommended_action'] = 'otp_verification'
                result['explanation'] = f"WARNING: Large transaction amount (${amount:,.0f})"
        
        # Account draining detection
        if sender_balance > 0 and amount / sender_balance >= 0.8:
            print(f"[OVERRIDE] Account draining detected: {amount/sender_balance:.1%}")
            result['fraud_probability'] = 0.95
            result['risk_level'] = 'HIGH'
            result['recommended_action'] = 'block'
            result['explanation'] = f"CRITICAL: Account draining detected!"
        
        # =============================================================
        # 5. Generate Explainable AI - Fraud Reasons
        # =============================================================
        # Get features computed during prediction
        features = risk_engine.compute_engineered_features(data)
        fraud_reasons = generate_fraud_reasons(
            features, 
            result['fraud_probability'], 
            result['risk_level']
        )
        
        # Add feedback-based reason if applicable
        if feedback_summary['scam_reports'] > 0:
            fraud_reasons.append(f"🚫 {feedback_summary['scam_reports']} users reported this receiver as scam")
        
        # =============================================================
        # 6. Update Receiver Profile
        # =============================================================
        transaction_record = {
            'amount': amount,
            'sender_id': sender_id,
            'timestamp': datetime.now().isoformat()
        }
        updated_profile = update_receiver_profile(receiver_id, transaction_record)
        
        # Add transaction ID if provided
        if 'transaction_id' in data:
            result['transaction_id'] = data['transaction_id']
        
        # Build comprehensive response
        response = {
            'success': True,
            'fraud_probability': result['fraud_probability'],
            'prediction': result.get('prediction', 1 if result['fraud_probability'] > 0.5 else 0),
            'risk_level': result['risk_level'],
            'recommended_action': result['recommended_action'],
            'explanation': result['explanation'],
            'reasons': fraud_reasons,
            'is_blacklisted': False,
            'receiver_profile': {
                'total_transactions': updated_profile['total_transactions'],
                'unique_senders': len(updated_profile['unique_senders']),
                'risk_score': updated_profile['risk_score'],
                'fraud_reports': updated_profile['fraud_reports']
            },
            'feedback_summary': feedback_summary
        }
        
        print(f"[FINAL] Probability: {result['fraud_probability']:.3f}, Risk: {result['risk_level']}")
        print(f"[REASONS] {len(fraud_reasons)} reasons generated")

        return jsonify(response)

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/explain', methods=['POST'])
def explain():
    """
    Get detailed explanation for a transaction.

    Same input format as /predict, but returns more detailed explanation.
    """
    if not risk_engine:
        return jsonify({
            'success': False,
            'error': 'Model not loaded. Please train the model first.'
        }), 503

    try:
        data = request.get_json()

        if not data:
            return jsonify({
                'success': False,
                'error': 'No data provided'
            }), 400

        # Get prediction
        result = risk_engine.predict(data)

        if not result.get('success'):
            return jsonify(result)

        # Build detailed explanation
        explanation = {
            'success': True,
            'transaction_id': data.get('transaction_id', 'unknown'),
            'fraud_probability': result['fraud_probability'],
            'risk_level': result['risk_level'],
            'recommended_action': result['recommended_action'],
            'summary': result['explanation'],
            'risk_breakdown': {}
        }

        # Add risk breakdown
        features = result.get('feature_values', {})

        explanation['risk_breakdown'] = {
            'transaction_risk': {
                'score': features.get('transaction_risk_score', 0),
                'factors': []
            },
            'sender_risk': {
                'score': features.get('sender_risk_score', 0),
                'is_new': features.get('sender_is_new', 0) == 1,
                'fraud_history': features.get('sender_fraud_rate', 0)
            },
            'receiver_risk': {
                'score': features.get('receiver_risk_score', 0),
                'is_new': features.get('receiver_is_new', 0) == 1,
                'fraud_history': features.get('receiver_fraud_rate', 0)
            },
            'behavioral_flags': {
                'sudden_spike': features.get('sudden_spike_flag', 0) == 1,
                'unusual_amount': features.get('unusual_amount_flag', 0) == 1,
                'large_amount': features.get('large_amount_flag', 0) == 1,
                'night_transaction': features.get('is_night', 0) == 1,
                'zero_balance_after': features.get('sender_zero_balance_after', 0) == 1
            }
        }

        # Add transaction details
        explanation['transaction_details'] = {
            'amount': data.get('transaction_amount', 0),
            'type': data.get('transaction_type', 'Unknown'),
            'sender_balance_change': data.get('sender_old_balance', 0) - data.get('sender_new_balance', 0),
            'receiver_balance_change': data.get('receiver_new_balance', 0) - data.get('receiver_old_balance', 0)
        }

        # Add recommendations
        if result['risk_level'] == 'HIGH':
            explanation['recommendations'] = [
                "Block transaction immediately",
                "Flag sender account for review",
                "Require manual approval from security team",
                "Log transaction for investigation"
            ]
        elif result['risk_level'] == 'MEDIUM':
            explanation['recommendations'] = [
                "Require OTP verification",
                "Send notification to sender",
                "Apply additional verification step",
                "Monitor account for 24 hours"
            ]
        else:
            explanation['recommendations'] = [
                "Allow transaction to proceed",
                "Log for routine monitoring"
            ]

        return jsonify(explanation)

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/feedback', methods=['POST'])
@limiter.limit("20 per minute")
def feedback():
    """
    Store user feedback about a transaction.
    Our system learns continuously from user feedback.
    Auto-blacklist accounts with >5 scam reports.

    Request Body:
    {
        "transaction_id": "txn_12345",
        "receiver_id": "receiver@upi",
        "feedback_type": "safe" or "scam",
        "user_id": "user_123",
        "notes": "Optional notes"
    }

    Response:
    {
        "success": true,
        "feedback_id": "abc123",
        "scam_count": 3,
        "safe_count": 1,
        "auto_blacklisted": false,
        "message": "Feedback recorded. Our system learns continuously from user feedback."
    }
    """
    try:
        data = request.get_json()

        if not data or 'transaction_id' not in data:
            return jsonify({
                'success': False,
                'error': 'transaction_id is required'
            }), 400

        if 'receiver_id' not in data:
            return jsonify({
                'success': False,
                'error': 'receiver_id is required'
            }), 400

        # Use enhanced submit_feedback function
        result = submit_feedback(
            transaction_id=data['transaction_id'],
            receiver_id=data['receiver_id'],
            feedback_type=data.get('feedback_type', 'safe'),
            user_id=data.get('user_id'),
            notes=data.get('notes')
        )

        return jsonify(result)

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


def check_velocity_fraud(sender_id, receiver_id, amount):
    """Check for velocity fraud patterns - multiple rapid transactions."""
    try:
        # Load recent transactions from log
        recent_transactions = []
        if os.path.exists(TRANSACTION_LOG_FILE):
            with open(TRANSACTION_LOG_FILE, 'r') as f:
                all_transactions = json.load(f)
                # Filter transactions from last 24 hours
                cutoff_time = (datetime.now() - pd.Timedelta(hours=24)).isoformat()
                recent_transactions = [
                    tx for tx in all_transactions 
                    if tx.get('sender_id') == sender_id 
                    and tx.get('receiver_id') == receiver_id
                    and tx.get('completed_at', '') > cutoff_time
                ]
        
        risk_factors = {
            'velocity_count': len(recent_transactions),
            'large_velocity_count': sum(1 for tx in recent_transactions if tx.get('amount', 0) >= 10000),
            'same_amount_repeated': sum(1 for tx in recent_transactions if abs(tx.get('amount', 0) - amount) < 0.01),
            'risk_score': 0.0,
            'reasons': []
        }
        
        # Calculate velocity risk
        if risk_factors['large_velocity_count'] >= 3:
            risk_factors['risk_score'] += 0.5
            risk_factors['reasons'].append(f"{risk_factors['large_velocity_count']} large payments to same recipient today")
        elif risk_factors['large_velocity_count'] >= 2:
            risk_factors['risk_score'] += 0.35
            risk_factors['reasons'].append("Multiple large payments to same recipient")
        
        if risk_factors['same_amount_repeated'] >= 2:
            risk_factors['risk_score'] += 0.2
            risk_factors['reasons'].append("Repeated identical amounts (suspicious pattern)")
        
        # Check rapid succession (within 5 minutes)
        cutoff_5min = (datetime.now() - pd.Timedelta(minutes=5)).isoformat()
        rapid_count = sum(1 for tx in recent_transactions if tx.get('completed_at', '') > cutoff_5min)
        if rapid_count > 0 and amount > 10000:
            risk_factors['risk_score'] += 0.25
            risk_factors['reasons'].append("Large payment soon after previous transaction")
        
        return risk_factors
        
    except Exception as e:
        print(f"Error checking velocity fraud: {e}")
        return {'risk_score': 0.0, 'reasons': []}


def retrain_model():
    """
    Retrain the ML model with new transaction data.
    This function loads recent transactions and feedback to update the model.
    """
    global risk_engine, ARTIFACTS
    
    try:
        print("\n🔄 Starting model retraining...")
        
        # Load transaction log
        transactions = []
        if os.path.exists(TRANSACTION_LOG_FILE):
            with open(TRANSACTION_LOG_FILE, 'r') as f:
                transactions = json.load(f)
        
        # Load feedback
        feedback_list = []
        if os.path.exists(FEEDBACK_FILE):
            with open(FEEDBACK_FILE, 'r') as f:
                feedback_list = json.load(f)
        
        if len(transactions) < 10:
            print("⚠️ Not enough transactions to retrain (need at least 10)")
            return False
        
        print(f"📊 Loading {len(transactions)} transactions for retraining...")
        
        # Convert to DataFrame
        df = pd.DataFrame(transactions)
        
        # Create labels based on feedback and velocity patterns
        labels = []
        for _, tx in df.iterrows():
            tx_id = tx.get('transaction_id', '')
            
            # Check if marked as fraud in feedback
            is_fraud = any(f['transaction_id'] == tx_id and f['user_feedback'] == 'fraud' 
                          for f in feedback_list)
            
            # Check velocity patterns
            velocity_risk = check_velocity_fraud(
                tx.get('sender_id'), 
                tx.get('receiver_id'), 
                tx.get('amount', 0)
            )
            
            # Label as fraud if: feedback says fraud OR high velocity risk
            if is_fraud or velocity_risk['risk_score'] > 0.5:
                labels.append(1)  # Fraud
            else:
                labels.append(0)  # Safe
        
        df['is_fraud'] = labels
        
        print(f"🎯 Fraud cases in training data: {sum(labels)} / {len(labels)}")
        
        # Compute features for all transactions
        feature_rows = []
        for _, tx in df.iterrows():
            features = risk_engine.compute_engineered_features(tx.to_dict())
            feature_rows.append(features)
        
        feature_df = pd.DataFrame(feature_rows)
        
        # Select only numeric columns that exist in feature_names
        available_features = [f for f in risk_engine.feature_names if f in feature_df.columns]
        X = feature_df[available_features].fillna(0)
        y = df['is_fraud']
        
        # Scale features
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)
        
        # Train new model
        print("🧠 Training Random Forest model...")
        from sklearn.ensemble import RandomForestClassifier
        
        model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            min_samples_split=5,
            random_state=42
        )
        
        model.fit(X_scaled, y)
        
        # Calculate accuracy on training data
        train_accuracy = model.score(X_scaled, y)
        print(f"✅ Training accuracy: {train_accuracy:.3f}")
        
        # Update global artifacts
        ARTIFACTS['model'] = model
        ARTIFACTS['scaler'] = scaler
        ARTIFACTS['feature_names'] = available_features
        
        # Reinitialize risk engine
        risk_engine = RiskEngine(
            model=model,
            scaler=scaler,
            feature_names=available_features,
            label_encoders=ARTIFACTS.get('label_encoders', {})
        )
        
        # Save updated model
        joblib.dump(ARTIFACTS, MODEL_ARTIFACTS_FILE)
        print(f"💾 Updated model saved to {MODEL_ARTIFACTS_FILE}")
        
        print("🎉 Model retraining completed successfully!\n")
        return True
        
    except Exception as e:
        print(f"❌ Error retraining model: {e}")
        import traceback
        traceback.print_exc()
        return False


# Schedule periodic retraining (every 24 hours)
def schedule_retraining():
    """Schedule model retraining every 24 hours."""
    while True:
        time.sleep(24 * 60 * 60)  # 24 hours
        retrain_model()

# Start retraining thread
retrain_thread = threading.Thread(target=schedule_retraining, daemon=True)
retrain_thread.start()


@app.route('/pay', methods=['POST'])
def pay():
    """
    Complete payment flow with fraud detection.
    
    This endpoint combines blacklist check, ML fraud detection, and receiver profiling
    to make a final decision on whether to allow, block, or require OTP for a payment.

    Request Body:
    {
        "sender_id": "user@payguard",
        "receiver_id": "recipient@upi",
        "amount": 1000.0,
        "note": "Payment for services"
    }

    Response:
    {
        "success": true,
        "decision": "ALLOW|OTP|BLOCK",
        "fraud_probability": 0.15,
        "risk_level": "LOW",
        "blacklist_check": "CLEAR|BLOCKED",
        "receiver_profile": {...},
        "reasons": [...]
    }
    """
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({
                'success': False,
                'error': 'No data provided'
            }), 400
        
        sender_id = data.get('sender_id', 'unknown')
        receiver_id = data.get('receiver_id')
        amount = data.get('amount', 0)
        
        if not receiver_id:
            return jsonify({
                'success': False,
                'error': 'receiver_id is required'
            }), 400
        
        if amount <= 0:
            return jsonify({
                'success': False,
                'error': 'amount must be positive'
            }), 400
        
        response = {
            'success': True,
            'transaction_id': f"TXN_{int(datetime.now().timestamp() * 1000)}",
            'sender_id': sender_id,
            'receiver_id': receiver_id,
            'amount': amount,
            'timestamp': datetime.now().isoformat()
        }
        
        # Step 1: Blacklist Check
        if is_blacklisted(receiver_id, 'receiver'):
            response['decision'] = 'BLOCK'
            response['blacklist_check'] = 'BLOCKED'
            response['risk_level'] = 'HIGH'
            response['fraud_probability'] = 0.95
            response['reasons'] = ['Receiver is in blacklist database']
            response['message'] = '⚠️ Transaction blocked: Known scammer detected'
            return jsonify(response), 403
        
        if is_blacklisted(sender_id, 'sender'):
            response['decision'] = 'BLOCK'
            response['blacklist_check'] = 'SENDER_BLOCKED'
            response['risk_level'] = 'HIGH'
            response['fraud_probability'] = 0.95
            response['reasons'] = ['Sender is blacklisted']
            response['message'] = '⚠️ Transaction blocked: Sender account restricted'
            return jsonify(response), 403
        
        response['blacklist_check'] = 'CLEAR'
        
        # Step 2: Get Receiver Profile
        profile = get_receiver_profile(receiver_id)
        response['receiver_profile'] = profile
        
        # Step 3: Velocity Fraud Detection
        velocity_check = check_velocity_fraud(sender_id, receiver_id, amount)
        
        # Step 4: ML Fraud Detection (if model available)
        fraud_probability = profile.get('risk_score', 0.3)  # Use profile risk as base
        
        if risk_engine:
            # Prepare transaction data for ML model
            ml_data = {
                'transaction_id': response['transaction_id'],
                'step': 1,
                'transaction_type': 'PAYMENT',
                'transaction_amount': amount,
                'sender_id': sender_id,
                'sender_old_balance': 50000,  # Simulated
                'sender_new_balance': 50000 - amount,
                'receiver_id': receiver_id,
                'receiver_old_balance': 0,
                'receiver_new_balance': amount
            }
            
            ml_result = risk_engine.predict(ml_data)
            if ml_result.get('success'):
                fraud_probability = ml_result['fraud_probability']
        
        # Step 5: Combine all risk factors
        combined_probability = (fraud_probability + profile.get('risk_score', 0.3)) / 2
        
        # Add velocity risk
        combined_probability += velocity_check['risk_score']
        
        # Adjust based on amount
        if amount > 10000:
            combined_probability += 0.1
        if amount > 50000:
            combined_probability += 0.15
        
        combined_probability = min(0.95, combined_probability)
        
        # Step 6: Determine Decision
        response['fraud_probability'] = round(combined_probability, 4)
        response['velocity_check'] = velocity_check
        
        # Build reasons list
        all_reasons = velocity_check['reasons'].copy()
        
        if combined_probability > 0.8:
            response['decision'] = 'BLOCK'
            response['risk_level'] = 'HIGH'
            if not all_reasons:
                all_reasons.append('High fraud probability detected')
            response['reasons'] = all_reasons
            response['message'] = '⚠️ High fraud risk - Transaction blocked'
            
        elif combined_probability > 0.5:
            response['decision'] = 'OTP'
            response['risk_level'] = 'MEDIUM'
            if not all_reasons:
                all_reasons.append('Medium risk detected')
            all_reasons.append('Additional verification required')
            response['reasons'] = all_reasons
            response['message'] = '🔐 OTP verification required'
            
        else:
            response['decision'] = 'ALLOW'
            response['risk_level'] = 'LOW'
            if not all_reasons:
                all_reasons.append('Low risk transaction')
            response['reasons'] = all_reasons
            response['message'] = '✅ Transaction approved'
        
        # Add first-time warning
        is_first_time = profile['total_transactions'] == 0
        response['first_transaction'] = is_first_time
        
        if is_first_time and response['decision'] != 'BLOCK':
            all_reasons.insert(0, 'First transaction with this recipient')
        
        return jsonify(response)
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/complete-payment', methods=['POST'])
def complete_payment():
    """
    Complete a payment after OTP verification or warning acknowledgment.
    Updates receiver profile and logs the transaction.

    Request Body:
    {
        "transaction_id": "TXN_12345",
        "sender_id": "user@payguard",
        "receiver_id": "recipient@upi",
        "amount": 1000.0,
        "warning_acknowledged": true
    }
    """
    try:
        data = request.get_json()
        
        if not data or 'transaction_id' not in data:
            return jsonify({
                'success': False,
                'error': 'transaction_id is required'
            }), 400
        
        transaction_data = {
            'transaction_id': data.get('transaction_id'),
            'sender_id': data.get('sender_id'),
            'receiver_id': data.get('receiver_id'),
            'amount': data.get('amount', 0),
            'warning_acknowledged': data.get('warning_acknowledged', False),
            'completed_at': datetime.now().isoformat()
        }
        
        # Update receiver profile
        if data.get('receiver_id'):
            update_receiver_profile(data['receiver_id'], transaction_data)
        
        # Log transaction
        log_transaction(transaction_data)
        
        return jsonify({
            'success': True,
            'message': 'Payment completed successfully',
            'transaction': transaction_data
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/receiver-profile/<receiver_id>', methods=['GET'])
def get_receiver_profile_endpoint(receiver_id):
    """Get receiver profile by ID."""
    try:
        profile = get_receiver_profile(receiver_id)
        return jsonify({
            'success': True,
            'receiver_id': receiver_id,
            'profile': profile
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/blacklist', methods=['GET'])
def get_blacklist():
    """Get current blacklist (admin only in production)."""
    try:
        blacklist = load_blacklist()
        return jsonify({
            'success': True,
            'blacklist': blacklist
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


# =============================================================================
# ERROR HANDLERS
# =============================================================================

@app.errorhandler(404)
def not_found(error):
    return jsonify({
        'success': False,
        'error': 'Endpoint not found',
        'available_endpoints': [
            'POST /predict - Fraud prediction',
            'POST /explain - Detailed explanation',
            'POST /pay - Complete payment with fraud check',
            'POST /complete-payment - Finalize payment',
            'POST /feedback - Submit user feedback',
            'GET /health - Health check',
            'GET /model-info - Model information',
            'GET /blacklist - View blacklist',
            'GET /receiver-profile/<id> - Get receiver profile'
        ]
    }), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({
        'success': False,
        'error': 'Internal server error'
    }), 500


# =============================================================================
# MAIN
# =============================================================================

if __name__ == '__main__':
    print("="*55)
    print("🚀 STARTING FRAUD DETECTION API SERVER")
    print("="*55)
    print(f"📍 Base Directory: {BASE_DIR}")
    print(f"📍 Models Directory: {MODELS_DIR}")
    print(f"📍 Database Directory: {DATABASE_DIR}")
    print("\n📡 Available Endpoints:")
    print("   POST http://127.0.0.1:5002/predict      - Fraud prediction")
    print("   POST http://127.0.0.1:5002/explain      - Detailed explanation")
    print("   POST http://127.0.0.1:5002/pay          - Payment with fraud check")
    print("   POST http://127.0.0.1:5002/complete-payment - Finalize payment")
    print("   POST http://127.0.0.1:5002/feedback     - Submit feedback")
    print("   GET  http://127.0.0.1:5002/health       - Health check")
    print("   GET  http://127.0.0.1:5002/model-info   - Model info")
    print("   GET  http://127.0.0.1:5002/blacklist    - View blacklist")
    print("\n🌐 Server running at: http://127.0.0.1:5002")
    print("="*55 + "\n")

    # Run Flask app
    app.run(host='0.0.0.0', port=5002, debug=True)
