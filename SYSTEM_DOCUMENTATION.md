# PayGuard - Advanced Fraud Detection System Documentation

## 🎯 System Overview

PayGuard is an AI-powered secure payment system with advanced fraud detection capabilities. This document describes the enhanced features that make the system production-ready and intelligent.

---

## 🧾 1. Explainable AI (XAI)

### Feature Description
When fraud is detected, the system doesn't just show a score - it provides clear, human-readable reasons for the detection.

### Implementation
- **Backend**: `generate_fraud_reasons()` function analyzes features and generates explanations
- **Frontend**: Fraud reasons displayed in warning popup with icons

### Example Output
```
⚠️ High Fraud Risk (82%)
Reasons:
- ⚠️ Account draining detected - sending 80%+ of balance
- 💰 Very large transaction amount ($50,000)
- 👤 New receiver - limited transaction history
- 🌙 Transaction during night hours
- 🔴 Receiver has high risk profile (75% risk)
```

### Risk Factors Tracked
- Account draining flags
- Transaction velocity
- Amount patterns
- Receiver history
- Time-based risks
- User feedback reports

---

## 🚫 2. Blacklist System (Manual + Auto)

### Implementation
- **Storage**: JSON file-based blacklist (`blacklist.json`)
- **Structure**:
```json
{
  "receivers": {
    "receiver@upi": {
      "reason": "Multiple fraud reports",
      "report_count": 5,
      "added_at": "2024-01-15T10:30:00",
      "entity_type": "receiver"
    }
  },
  "senders": { ... }
}
```

### Logic
When a transaction is initiated:
1. Check if receiver is in blacklist
2. If blacklisted → BLOCK transaction immediately
3. Show: "🚫 This account is marked as SCAM in our blacklist"

### API Integration
```python
if is_blacklisted(receiver_id, 'receiver'):
    return {
        'success': True,
        'fraud_probability': 0.99,
        'risk_level': 'CRITICAL',
        'recommended_action': 'block',
        'is_blacklisted': True,
        'reasons': ['🚫 This account is marked as SCAM']
    }
```

---

## 🔴 3. Auto Blacklist System

### Smart Feature
The system automatically blacklists frequently reported scam accounts.

### Threshold
- **Trigger**: 5+ scam reports on a receiver
- **Action**: Automatically add to blacklist
- **Notification**: Users see "🚫 Receiver automatically blacklisted!"

### Implementation
```python
def submit_feedback(...):
    # Count feedback for receiver
    scam_count = sum(1 for f in feedback if f['feedback_type'] == 'scam')
    
    # AUTO-BLACKLIST: If scam reports exceed threshold (5)
    if scam_count >= 5:
        add_to_blacklist(receiver_id, 
            reason='auto_blacklist: multiple fraud reports')
```

### User Message
> "Our system automatically blacklists frequently reported scam accounts."

---

## 🔄 4. Feedback Learning System

### User Feedback Collection
After every transaction, users can provide feedback:
- **"Mark as Safe"** - Transaction was legitimate
- **"Mark as Scam"** - Transaction was fraudulent

### Backend Processing
```python
def submit_feedback(transaction_id, receiver_id, feedback_type, ...):
    # Store feedback
    # Update receiver profile fraud_reports count
    # Recalculate receiver risk score
    # Auto-blacklist if threshold exceeded
```

### Learning Logic
- Feedback stored in `feedback.json`
- Receiver risk score updated based on scam ratio
- More scam reports = higher risk score
- System learns continuously from user feedback

### User Message
> "Our system learns continuously from user feedback."

---

## 🧠 5. Enhanced Fraud Detection

### ML Model Integration
- Uses trained model (`fraud_model.pkl`)
- Real-time prediction on backend API
- Feature engineering for transaction patterns

### Features Used
```python
features = {
    'transaction_amount': amount,
    'sender_old_balance': balance,
    'receiver_total_txns': profile['total_transactions'],
    'receiver_fraud_rate': feedback_summary['scam_ratio'],
    'receiver_risk_score': profile['risk_score'],
    'is_night': hour < 6 or hour > 22,
    # ... and more
}
```

### Decision Logic
```
IF fraud_probability > 0.8 → BLOCK
IF fraud_probability > 0.5 → OTP VERIFICATION
ELSE → ALLOW
```

### Rule-Based Overrides
- Amount >= $50,000 → Force HIGH risk
- Account draining (80%+ balance) → Force BLOCK
- Blacklisted receiver → Force BLOCK

---

## 🔐 6. API Security

### Authentication
- Token-based authentication (JWT/Firebase tokens)
- Token validation middleware
- User context tracking (`g.user_id`)

### Rate Limiting
```python
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["10 per minute"]
)

@app.route('/predict', methods=['POST'])
@limiter.limit("10 per minute")
def predict():
    ...
```

### Request Validation
- Required field validation
- Data type checking
- Malformed request handling

### Security Message
> "We ensure backend security using authentication and request validation."

---

## 📊 7. Receiver Risk Score

### Profile Structure
```json
{
  "total_transactions": 15,
  "unique_senders": 8,
  "avg_amount": 2500,
  "total_amount": 37500,
  "fraud_reports": 2,
  "feedback_score": -1,
  "risk_score": 0.65,
  "first_seen": "2024-01-01",
  "last_transaction": "2024-01-15"
}
```

### Risk Calculation
```python
risk_factors = 0
if sender_count > 5:  # Many different senders
    risk_factors += 0.3
if txn_count < 3:     # New account
    risk_factors += 0.2
if fraud_reports > 0:
    risk_factors += min(fraud_reports * 0.3, 0.6)

risk_score = min(0.95, max(0.05, 0.3 + risk_factors))
```

### Frontend Display
- Risk score shown in fraud warning modal
- Color-coded: Red (>70%), Orange (>40%), Green (<40%)
- Fraud reports count displayed

---

## ⛓️ 8. Blockchain Integration (Future Scope)

### Concept
In future, we can store transaction logs in a tamper-proof blockchain to make them immutable and more secure.

### Benefits
1. **Immutability**: Transaction records cannot be altered
2. **Transparency**: All parties can verify transactions
3. **Decentralization**: No single point of failure
4. **Smart Contracts**: Automated fraud detection rules

### Implementation Idea
```python
# Future blockchain integration
class BlockchainLogger:
    def log_transaction(self, transaction):
        block = {
            'transaction_id': txn_id,
            'sender': sender_id,
            'receiver': receiver_id,
            'amount': amount,
            'timestamp': datetime.now(),
            'previous_hash': self.get_last_hash()
        }
        self.chain.append(block)
```

### Future Enhancement
> "In future, we can store transactions on blockchain to make them tamper-proof and more secure."

---

## 🎯 Final System Capabilities

### Production-Ready Features
✅ Explainable AI - Clear fraud reasons
✅ Blacklist System - Manual + Automatic
✅ Auto Blacklist - Smart threshold detection
✅ Feedback Learning - Continuous improvement
✅ ML Model - Real backend prediction
✅ API Security - Auth + Rate limiting
✅ Receiver Profiling - Dynamic risk scoring

### API Endpoints
```
POST /predict          - Fraud prediction with XAI
POST /feedback         - Submit user feedback
GET /blacklist         - View blacklisted accounts
GET /receiver-profile  - Get receiver risk profile
GET /health            - System health check
GET /model-info        - ML model information
```

### Security Features
- Rate limiting (10 req/min)
- Token-based authentication
- Input validation
- Blacklist blocking
- Fraud reason explanations

---

## 🚀 System Status

**Status**: ✅ Production Ready

**Version**: 2.0.0 (Advanced Features)

**Last Updated**: April 2026

**Next Steps**: 
- Deploy to production
- Monitor feedback learning
- Collect performance metrics
- Consider blockchain integration (Phase 3)
