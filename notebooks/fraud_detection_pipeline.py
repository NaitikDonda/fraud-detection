"""
🔒 Fraud Detection System - Complete Pipeline

PS-401: Secure & Privacy-Preserving Digital Transaction Systems

This script contains the complete pipeline for:
- Data loading with chunk-based processing
- Data preprocessing and standardization
- Advanced feature engineering
- Model training with class imbalance handling
- Explainable AI with SHAP
- Model evaluation and saving
"""

# =============================================================================
# 1. SETUP AND IMPORTS
# =============================================================================

# Core libraries
import pandas as pd
import numpy as np
import warnings
import gc
import os
import joblib
import json
from datetime import datetime

# Scikit-learn imports
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler, LabelEncoder, RobustScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, classification_report,
    roc_curve, precision_recall_curve
)

# Imbalanced learning
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler
from imblearn.pipeline import Pipeline as ImbPipeline

# XGBoost
import xgboost as xgb

# SHAP for explainability
import shap

# Visualization
import matplotlib.pyplot as plt
import seaborn as sns

# Suppress warnings
warnings.filterwarnings('ignore')

print('✅ All libraries imported successfully!')
print(f'📊 NumPy version: {np.__version__}')
print(f'📊 Pandas version: {pd.__version__}')
print(f'📊 XGBoost version: {xgb.__version__}')


# =============================================================================
# 2. CONFIGURATION AND PATHS
# =============================================================================

# Configuration
CHUNK_SIZE = 100000  # Process 100k rows at a time
RANDOM_STATE = 42
TEST_SIZE = 0.2

# Paths
BASE_DIR = '/Users/naitikdonda/Desktop/Fraud Detection Hackathon'
DATASET_DIR = os.path.join(BASE_DIR, 'dataset')
MODELS_DIR = os.path.join(BASE_DIR, 'models')

# Dataset files
DATASETS = {
    'creditcard': os.path.join(DATASET_DIR, 'creditcard_scam.csv'),
    'scam2': os.path.join(DATASET_DIR, 'scam2.csv'),
    'scam3': os.path.join(DATASET_DIR, 'scam3.csv')
}

print(f'📁 Base Directory: {BASE_DIR}')
print(f'📁 Dataset Directory: {DATASET_DIR}')
print(f'📁 Models Directory: {MODELS_DIR}')
print(f'📦 Chunk Size: {CHUNK_SIZE:,} rows')


# =============================================================================
# 3. UTILITY FUNCTIONS FOR MEMORY OPTIMIZATION
# =============================================================================

def optimize_memory(df):
    """
    Optimize DataFrame memory usage by converting to appropriate dtypes.
    """
    start_mem = df.memory_usage().sum() / 1024**2
    print(f'Memory usage before optimization: {start_mem:.2f} MB')

    for col in df.columns:
        col_type = df[col].dtype

        # Skip object/string columns for numeric optimization
        # Handle both old-style object and new pandas 3.0 StringDtype
        try:
            if col_type == object or str(col_type).startswith('string') or str(col_type).startswith('String'):
                # Convert to category if low cardinality
                num_unique = df[col].nunique()
                num_total = len(df[col])
                if num_unique / num_total < 0.5:
                    df[col] = df[col].astype('category')
                continue
        except:
            # If we can't determine type, skip optimization for this column
            continue

        # Check if column is numeric - use try/except for safety
        try:
            if pd.api.types.is_integer_dtype(col_type):
                c_min = df[col].min()
                c_max = df[col].max()

                if c_min > np.iinfo(np.int8).min and c_max < np.iinfo(np.int8).max:
                    df[col] = df[col].astype(np.int8)
                elif c_min > np.iinfo(np.int16).min and c_max < np.iinfo(np.int16).max:
                    df[col] = df[col].astype(np.int16)
                elif c_min > np.iinfo(np.int32).min and c_max < np.iinfo(np.int32).max:
                    df[col] = df[col].astype(np.int32)
                else:
                    df[col] = df[col].astype(np.int64)

            elif pd.api.types.is_float_dtype(col_type):
                # Use float32 for all floats (good balance of precision and memory)
                df[col] = df[col].astype(np.float32)
        except Exception as e:
            # Skip this column if we can't optimize it
            print(f"  Warning: Could not optimize column {col}: {e}")
            continue

    end_mem = df.memory_usage().sum() / 1024**2
    print(f'Memory usage after optimization: {end_mem:.2f} MB')
    if start_mem > 0:
        print(f'Decreased by {100 * (start_mem - end_mem) / start_mem:.1f}%')

    return df

def get_file_info(filepath):
    """Get file size and row count efficiently."""
    size_mb = os.path.getsize(filepath) / (1024 * 1024)
    # Count rows without loading full file
    with open(filepath, 'r') as f:
        row_count = sum(1 for _ in f) - 1  # subtract header
    return size_mb, row_count

print('✅ Memory optimization functions defined')


# =============================================================================
# 4. DATASET INFORMATION AND ANALYSIS
# =============================================================================

print("\n" + "="*50)
print("📊 DATASET INFORMATION")
print("="*50)

# Check dataset information
for name, filepath in DATASETS.items():
    if os.path.exists(filepath):
        size_mb, rows = get_file_info(filepath)
        print(f"\n📊 {name.upper()} Dataset:")
        print(f"   Size: {size_mb:.2f} MB")
        print(f"   Rows: {rows:,}")

        # Read first few rows to see columns
        sample = pd.read_csv(filepath, nrows=3)
        print(f"   Columns: {list(sample.columns)}")
    else:
        print(f"❌ {name} not found at {filepath}")


# =============================================================================
# 5. CHUNK-BASED DATA LOADING FUNCTION
# =============================================================================

def load_transaction_data_chunks(filepath, chunksize=CHUNK_SIZE, sample_frac=None):
    """
    Load transaction data in chunks to handle large files.

    Parameters:
    -----------
    filepath : str
        Path to CSV file
    chunksize : int
        Number of rows per chunk
    sample_frac : float or None
        If provided, sample this fraction of data

    Returns:
    --------
    pd.DataFrame : Loaded and combined dataframe
    """
    print(f"\n📥 Loading data from: {filepath}")
    print(f"   Chunk size: {chunksize:,} rows")

    chunks = []
    chunk_count = 0

    for chunk in pd.read_csv(filepath, chunksize=chunksize, low_memory=False):
        chunk_count += 1

        # Sample if requested
        if sample_frac and sample_frac < 1.0:
            chunk = chunk.sample(frac=sample_frac, random_state=RANDOM_STATE)

        # Optimize memory
        chunk = optimize_memory(chunk)

        chunks.append(chunk)

        if chunk_count % 5 == 0:
            print(f"   Processed {chunk_count} chunks...")

        # Force garbage collection every 10 chunks
        if chunk_count % 10 == 0:
            gc.collect()

    print(f"   Total chunks processed: {chunk_count}")

    # Combine all chunks
    df = pd.concat(chunks, ignore_index=True)
    del chunks
    gc.collect()

    print(f"✅ Loaded {len(df):,} rows and {len(df.columns)} columns")
    return df

print('✅ Chunk-based loading function defined')


# =============================================================================
# 6. LOAD AND STANDARDIZE TRANSACTION DATASETS
# =============================================================================

print("\n" + "="*50)
print("📥 LOADING TRANSACTION DATA")
print("="*50)

# For faster development, sample 10% of data (adjust as needed)
SAMPLE_FRAC = 0.1  # Use 0.1 for 10% sample, 1.0 for full data

# Load scam2 dataset
df_transactions = load_transaction_data_chunks(
    DATASETS['scam2'],
    chunksize=CHUNK_SIZE,
    sample_frac=SAMPLE_FRAC
)

print(f"\n📊 Transaction Dataset Shape: {df_transactions.shape}")
print(f"   Columns: {list(df_transactions.columns)}")
print(f"\n🔍 First few rows:")
print(df_transactions.head())


# =============================================================================
# 7. DATA PREPROCESSING PIPELINE
# =============================================================================

class DataPreprocessor:
    """
    Comprehensive data preprocessing pipeline.
    """

    def __init__(self):
        self.label_encoders = {}
        self.scalers = {}
        self.numeric_fill_values = {}
        self.categorical_fill_values = {}

    def standardize_columns(self, df):
        """Standardize column names."""
        column_mapping = {
            'step': 'step',
            'type': 'transaction_type',
            'amount': 'transaction_amount',
            'nameOrig': 'sender_id',
            'oldbalanceOrg': 'sender_old_balance',
            'newbalanceOrig': 'sender_new_balance',
            'nameDest': 'receiver_id',
            'oldbalanceDest': 'receiver_old_balance',
            'newbalanceDest': 'receiver_new_balance',
            'isFraud': 'is_fraud',
            'isFlaggedFraud': 'is_flagged_fraud'
        }

        df = df.rename(columns=column_mapping)
        print(f"✅ Standardized column names")
        return df

    def handle_missing_values(self, df):
        """Handle missing values."""
        print("\n🧹 Handling missing values...")

        missing_before = df.isnull().sum().sum()
        print(f"   Missing values before: {missing_before}")

        # Separate numeric and categorical
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        categorical_cols = df.select_dtypes(include=['object', 'category']).columns

        # Fill numeric with median
        for col in numeric_cols:
            if df[col].isnull().sum() > 0:
                fill_value = df[col].median()
                self.numeric_fill_values[col] = fill_value
                df[col] = df[col].fillna(fill_value)

        # Fill categorical with mode
        for col in categorical_cols:
            if df[col].isnull().sum() > 0:
                fill_value = df[col].mode()[0] if not df[col].mode().empty else 'Unknown'
                self.categorical_fill_values[col] = fill_value
                df[col] = df[col].fillna(fill_value)

        missing_after = df.isnull().sum().sum()
        print(f"   Missing values after: {missing_after}")

        return df

    def remove_duplicates(self, df):
        """Remove duplicate rows."""
        print("\n🧹 Removing duplicates...")
        before = len(df)
        df = df.drop_duplicates()
        after = len(df)
        print(f"   Removed {before - after} duplicate rows")
        return df

    def encode_categorical(self, df):
        """Encode categorical variables."""
        print("\n🔤 Encoding categorical variables...")

        categorical_cols = df.select_dtypes(include=['object', 'category']).columns

        for col in categorical_cols:
            if col not in ['sender_id', 'receiver_id']:  # Don't encode ID columns
                le = LabelEncoder()
                df[col] = le.fit_transform(df[col].astype(str))
                self.label_encoders[col] = le
                print(f"   Encoded: {col}")

        return df

    def preprocess(self, df):
        """Run full preprocessing pipeline."""
        print("\n" + "="*50)
        print("🔧 DATA PREPROCESSING PIPELINE")
        print("="*50)

        # Standardize columns
        df = self.standardize_columns(df)

        # Handle missing values
        df = self.handle_missing_values(df)

        # Remove duplicates
        df = self.remove_duplicates(df)

        # Encode categorical
        df = self.encode_categorical(df)

        print(f"\n✅ Preprocessing complete. Shape: {df.shape}")
        return df

# Initialize preprocessor
preprocessor = DataPreprocessor()

# Run preprocessing
df_processed = preprocessor.preprocess(df_transactions.copy())

# Display info
print(f"\n📊 Processed Dataset Info:")
print(f"   Shape: {df_processed.shape}")
print(f"   Columns: {list(df_processed.columns)}")
print(f"\n📊 Data Types:")
print(df_processed.dtypes)


# =============================================================================
# 8. ADVANCED FEATURE ENGINEERING
# =============================================================================

class FeatureEngineer:
    """
    Advanced feature engineering for fraud detection.
    Creates transaction, receiver, behavior, and account features.
    """

    def __init__(self):
        self.sender_stats = None
        self.receiver_stats = None

    def create_transaction_features(self, df):
        """
        Create transaction-based features.
        """
        print("\n💰 Creating transaction features...")

        # Transaction amount features
        df['amount_log'] = np.log1p(df['transaction_amount'])

        # Balance change features
        df['sender_balance_change'] = df['sender_old_balance'] - df['sender_new_balance']
        df['receiver_balance_change'] = df['receiver_new_balance'] - df['receiver_old_balance']

        # Balance ratio features
        df['amount_to_sender_old_balance_ratio'] = df['transaction_amount'] / (df['sender_old_balance'] + 1)
        df['amount_to_receiver_old_balance_ratio'] = df['transaction_amount'] / (df['receiver_old_balance'] + 1)

        # Zero balance flags
        df['sender_zero_balance_after'] = (df['sender_new_balance'] == 0).astype(int)
        df['receiver_zero_balance_before'] = (df['receiver_old_balance'] == 0).astype(int)

        # Is exact withdrawal
        df['is_exact_withdrawal'] = (df['sender_balance_change'] == df['transaction_amount']).astype(int)

        print(f"   Created {9} transaction features")
        return df

    def create_sender_receiver_features(self, df):
        """
        Create sender and receiver profiling features.
        """
        print("\n👤 Creating sender/receiver features...")

        # Calculate sender statistics
        sender_stats = df.groupby('sender_id').agg({
            'transaction_amount': ['count', 'mean', 'std', 'sum', 'max'],
            'receiver_id': 'nunique',
            'is_fraud': ['sum', 'mean']
        }).reset_index()

        sender_stats.columns = ['sender_id', 'sender_total_txns', 'sender_avg_amount',
                               'sender_std_amount', 'sender_total_amount', 'sender_max_amount',
                               'sender_unique_receivers', 'sender_fraud_count', 'sender_fraud_rate']

        # Calculate receiver statistics
        receiver_stats = df.groupby('receiver_id').agg({
            'transaction_amount': ['count', 'mean', 'std', 'sum', 'max'],
            'sender_id': 'nunique',
            'is_fraud': ['sum', 'mean']
        }).reset_index()

        receiver_stats.columns = ['receiver_id', 'receiver_total_txns', 'receiver_avg_amount',
                                 'receiver_std_amount', 'receiver_total_amount', 'receiver_max_amount',
                                 'receiver_unique_senders', 'receiver_fraud_count', 'receiver_fraud_rate']

        # Fill NaN std with 0
        sender_stats['sender_std_amount'] = sender_stats['sender_std_amount'].fillna(0)
        receiver_stats['receiver_std_amount'] = receiver_stats['receiver_std_amount'].fillna(0)

        # Merge back to main dataframe
        df = df.merge(sender_stats, on='sender_id', how='left')
        df = df.merge(receiver_stats, on='receiver_id', how='left')

        # Store for future use
        self.sender_stats = sender_stats
        self.receiver_stats = receiver_stats

        # Create derived features
        df['sender_receiver_txn_ratio'] = df['sender_total_txns'] / (df['receiver_total_txns'] + 1)
        df['sender_receiver_amount_ratio'] = df['sender_avg_amount'] / (df['receiver_avg_amount'] + 1)

        # New account flags (low transaction count)
        df['sender_is_new'] = (df['sender_total_txns'] <= 2).astype(int)
        df['receiver_is_new'] = (df['receiver_total_txns'] <= 2).astype(int)

        print(f"   Created sender/receiver profile features")
        return df

    def create_behavior_features(self, df):
        """
        Create behavior-based anomaly features.
        """
        print("\n🎯 Creating behavior features...")

        # Amount anomaly flags
        df['amount_above_sender_avg'] = (df['transaction_amount'] > df['sender_avg_amount']).astype(int)
        df['amount_above_receiver_avg'] = (df['transaction_amount'] > df['receiver_avg_amount']).astype(int)

        # Sudden spike flag (amount > 3x sender's average)
        df['sudden_spike_flag'] = (df['transaction_amount'] > 3 * df['sender_avg_amount']).astype(int)

        # Unusual amount flag (amount > 2x std above mean)
        df['unusual_amount_flag'] = (
            df['transaction_amount'] > (df['sender_avg_amount'] + 2 * df['sender_std_amount'])
        ).astype(int)

        # Large amount flag
        df['large_amount_flag'] = (df['transaction_amount'] > df['transaction_amount'].quantile(0.95)).astype(int)

        # Transaction type risk (based on fraud rate by type)
        type_fraud_rate = df.groupby('transaction_type')['is_fraud'].mean()
        df['transaction_type_risk'] = df['transaction_type'].map(type_fraud_rate)

        print(f"   Created behavior anomaly features")
        return df

    def create_time_features(self, df):
        """
        Create time-based features.
        """
        print("\n⏰ Creating time features...")

        # Hour of day (assuming step is hour)
        df['hour'] = df['step'] % 24
        df['day'] = df['step'] // 24

        # Time period features
        df['is_night'] = ((df['hour'] >= 0) & (df['hour'] < 6)).astype(int)
        df['is_morning'] = ((df['hour'] >= 6) & (df['hour'] < 12)).astype(int)
        df['is_afternoon'] = ((df['hour'] >= 12) & (df['hour'] < 18)).astype(int)
        df['is_evening'] = ((df['hour'] >= 18) & (df['hour'] < 24)).astype(int)

        # Weekend flag (assuming day 0-4 are weekdays)
        df['is_weekend'] = (df['day'] % 7 >= 5).astype(int)

        print(f"   Created time-based features")
        return df

    def create_risk_scores(self, df):
        """
        Create composite risk scores.
        """
        print("\n⚠️ Creating risk scores...")

        # Receiver risk score
        df['receiver_risk_score'] = (
            df['receiver_fraud_rate'] * 0.4 +
            (1 / (df['receiver_total_txns'] + 1)) * 0.2 +  # New receiver risk
            (df['receiver_unique_senders'] == 1).astype(int) * 0.2 +  # Single sender risk
            df['receiver_zero_balance_before'] * 0.2
        )

        # Sender risk score
        df['sender_risk_score'] = (
            df['sender_fraud_rate'] * 0.5 +
            (1 / (df['sender_total_txns'] + 1)) * 0.3 +
            df['sender_zero_balance_after'] * 0.2
        )

        # Transaction risk score
        df['transaction_risk_score'] = (
            df['transaction_type_risk'] * 0.25 +
            df['sudden_spike_flag'] * 0.2 +
            df['unusual_amount_flag'] * 0.2 +
            df['large_amount_flag'] * 0.15 +
            df['is_night'] * 0.1 +
            df['sender_is_new'] * 0.1
        )

        print(f"   Created composite risk scores")
        return df

    def engineer_features(self, df):
        """Run full feature engineering pipeline."""
        print("\n" + "="*50)
        print("🔧 FEATURE ENGINEERING PIPELINE")
        print("="*50)

        # Transaction features
        df = self.create_transaction_features(df)

        # Sender/Receiver features
        df = self.create_sender_receiver_features(df)

        # Behavior features
        df = self.create_behavior_features(df)

        # Time features
        df = self.create_time_features(df)

        # Risk scores
        df = self.create_risk_scores(df)

        # Fill any NaN values created during feature engineering
        df = df.fillna(0)

        print(f"\n✅ Feature engineering complete. Shape: {df.shape}")
        print(f"   Total features: {len(df.columns)}")

        return df

# Initialize feature engineer
feature_engineer = FeatureEngineer()

# Run feature engineering
df_engineered = feature_engineer.engineer_features(df_processed.copy())

# Display new features
print(f"\n📊 New Features Created:")
new_features = [col for col in df_engineered.columns if col not in df_processed.columns]
for i, feat in enumerate(new_features, 1):
    print(f"   {i:2d}. {feat}")

print(f"\n📊 Final Dataset Shape: {df_engineered.shape}")
print(f"   Memory: {df_engineered.memory_usage().sum() / 1024**2:.2f} MB")


# =============================================================================
# 9. DATA ANALYSIS AND VISUALIZATION
# =============================================================================

# Class distribution analysis
fraud_counts = df_engineered['is_fraud'].value_counts()
fraud_pct = df_engineered['is_fraud'].value_counts(normalize=True) * 100

print("\n" + "="*50)
print("📊 CLASS DISTRIBUTION ANALYSIS")
print("="*50)
print(f"\n   Non-Fraud (0): {fraud_counts[0]:,} ({fraud_pct[0]:.2f}%)")
print(f"   Fraud (1): {fraud_counts[1]:,} ({fraud_pct[1]:.2f}%)")
print(f"   Imbalance Ratio: {fraud_counts[0] / fraud_counts[1]:.0f}:1")

# Plot class distribution
plt.figure(figsize=(12, 4))

plt.subplot(1, 2, 1)
fraud_counts.plot(kind='bar', color=['green', 'red'])
plt.title('Fraud Distribution (Count)')
plt.xlabel('Class')
plt.ylabel('Count')
plt.xticks([0, 1], ['Non-Fraud', 'Fraud'], rotation=0)

plt.subplot(1, 2, 2)
plt.pie(fraud_counts, labels=['Non-Fraud', 'Fraud'], autopct='%1.2f%%',
        colors=['green', 'red'], startangle=90)
plt.title('Fraud Distribution (Percentage)')

plt.tight_layout()
plt.savefig(os.path.join(BASE_DIR, 'fraud_distribution.png'), dpi=150, bbox_inches='tight')
plt.close()
print("\n📊 Saved plot: fraud_distribution.png")


# =============================================================================
# 10. PREPARE DATA FOR MODELING
# =============================================================================

print("\n" + "="*50)
print("🔧 PREPARING DATA FOR MODELING")
print("="*50)

# Select features for modeling
# Exclude ID columns and target
id_cols = ['sender_id', 'receiver_id']
target_col = 'is_fraud'

# Get feature columns
feature_cols = [col for col in df_engineered.columns if col not in id_cols + [target_col, 'is_flagged_fraud']]

print(f"\n📊 Selected {len(feature_cols)} features for modeling:")
for i, col in enumerate(feature_cols, 1):
    print(f"   {i:2d}. {col}")

# Create X and y
X = df_engineered[feature_cols].copy()
y = df_engineered[target_col].copy()

print(f"\n📊 Final data shape:")
print(f"   X: {X.shape}")
print(f"   y: {y.shape}")

# Split data
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=y
)

print(f"\n📊 Train-Test Split:")
print(f"   X_train: {X_train.shape}")
print(f"   X_test: {X_test.shape}")
print(f"   y_train: {y_train.shape} (Fraud: {y_train.sum():,})")
print(f"   y_test: {y_test.shape} (Fraud: {y_test.sum():,})")

# Scale features
print("\n🔧 Scaling features...")
scaler = RobustScaler()  # Robust to outliers
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)
print("✅ Features scaled using RobustScaler")


# =============================================================================
# 11. HANDLE CLASS IMBALANCE WITH SMOTE
# =============================================================================

print("\n" + "="*50)
print("⚖️ CLASS IMBALANCE HANDLING WITH SMOTE")
print("="*50)

print(f"\nBefore SMOTE:")
print(f"   Class 0 (Non-Fraud): {(y_train == 0).sum():,}")
print(f"   Class 1 (Fraud): {(y_train == 1).sum():,}")

# Apply SMOTE
smote = SMOTE(random_state=RANDOM_STATE, sampling_strategy='auto')
X_train_balanced, y_train_balanced = smote.fit_resample(X_train_scaled, y_train)

print(f"\nAfter SMOTE:")
print(f"   Class 0 (Non-Fraud): {(y_train_balanced == 0).sum():,}")
print(f"   Class 1 (Fraud): {(y_train_balanced == 1).sum():,}")
print(f"   Total training samples: {len(y_train_balanced):,}")


# =============================================================================
# 12. MODEL TRAINING AND COMPARISON
# =============================================================================

print("\n" + "="*50)
print("🚀 MODEL TRAINING")
print("="*50)

# Define models
models = {
    'Logistic Regression': LogisticRegression(
        max_iter=1000,
        random_state=RANDOM_STATE,
        class_weight='balanced',
        n_jobs=-1
    ),
    'Random Forest': RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=10,
        min_samples_leaf=5,
        random_state=RANDOM_STATE,
        class_weight='balanced',
        n_jobs=-1
    ),
    'XGBoost': xgb.XGBClassifier(
        n_estimators=100,
        max_depth=10,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        random_state=RANDOM_STATE,
        scale_pos_weight=(y_train == 0).sum() / (y_train == 1).sum(),  # Handle imbalance
        n_jobs=-1,
        eval_metric='logloss'
    )
}

print('✅ Models defined:')
for name in models.keys():
    print(f"   - {name}")

# Training function
def train_and_evaluate_model(name, model, X_train, y_train, X_test, y_test, feature_names):
    """
    Train and evaluate a model.
    """
    print(f"\n{'='*60}")
    print(f"🤖 Training: {name}")
    print(f"{'='*60}")

    # Train
    print("⏳ Training in progress...")
    model.fit(X_train, y_train)
    print("✅ Training complete!")

    # Predictions
    y_pred = model.predict(X_test)
    y_pred_proba = model.predict_proba(X_test)[:, 1]

    # Metrics
    metrics = {
        'Accuracy': accuracy_score(y_test, y_pred),
        'Precision': precision_score(y_test, y_pred),
        'Recall': recall_score(y_test, y_pred),
        'F1-Score': f1_score(y_test, y_pred),
        'ROC-AUC': roc_auc_score(y_test, y_pred_proba)
    }

    print(f"\n📊 Performance Metrics:")
    for metric, value in metrics.items():
        print(f"   {metric}: {value:.4f}")

    # Classification report
    print(f"\n📋 Classification Report:")
    print(classification_report(y_test, y_pred, target_names=['Non-Fraud', 'Fraud']))

    # Confusion matrix
    cm = confusion_matrix(y_test, y_pred)
    print(f"\n📊 Confusion Matrix:")
    print(f"                  Predicted")
    print(f"                 NF    F")
    print(f"   Actual NF   [{cm[0,0]:4d}  {cm[0,1]:4d}]")
    print(f"          F    [{cm[1,0]:4d}  {cm[1,1]:4d}]")

    # Feature importance (if available)
    if hasattr(model, 'feature_importances_') or hasattr(model, 'coef_'):
        print(f"\n🔍 Top 10 Important Features:")
        if hasattr(model, 'feature_importances_'):
            importances = model.feature_importances_
        else:
            importances = np.abs(model.coef_[0])

        feat_imp = pd.DataFrame({
            'feature': feature_names,
            'importance': importances
        }).sort_values('importance', ascending=False)

        for idx, row in feat_imp.head(10).iterrows():
            print(f"   {row['feature']:30s}: {row['importance']:.4f}")

    return model, metrics, y_pred_proba

# Train all models
results = {}
trained_models = {}

for name, model in models.items():
    trained_model, metrics, y_pred_proba = train_and_evaluate_model(
        name, model,
        X_train_balanced, y_train_balanced,
        X_test_scaled, y_test,
        feature_cols
    )
    results[name] = {
        'metrics': metrics,
        'predictions': y_pred_proba
    }
    trained_models[name] = trained_model

    # Free memory
    gc.collect()


# =============================================================================
# 13. MODEL COMPARISON AND SELECTION
# =============================================================================

print("\n" + "="*50)
print("📊 MODEL COMPARISON")
print("="*50)

# Compare all models
comparison_df = pd.DataFrame({
    name: result['metrics'] for name, result in results.items()
}).T

print("\n📊 Model Comparison:")
print(comparison_df.round(4))

# Select best model based on F1-Score (best balance of precision and recall)
best_model_name = comparison_df['F1-Score'].idxmax()
best_model = trained_models[best_model_name]

print(f"\n🏆 BEST MODEL: {best_model_name}")
print(f"   F1-Score: {comparison_df.loc[best_model_name, 'F1-Score']:.4f}")
print(f"   Precision: {comparison_df.loc[best_model_name, 'Precision']:.4f}")
print(f"   Recall: {comparison_df.loc[best_model_name, 'Recall']:.4f}")
print(f"   ROC-AUC: {comparison_df.loc[best_model_name, 'ROC-AUC']:.4f}")


# =============================================================================
# 14. RISK ENGINE IMPLEMENTATION
# =============================================================================

print("\n" + "="*50)
print("⚠️ RISK ENGINE IMPLEMENTATION")
print("="*50)

class RiskEngine:
    """
    Risk scoring engine that converts model probabilities to risk levels
    and generates explanations.
    """

    def __init__(self, model, scaler, feature_names, explainer=None):
        self.model = model
        self.scaler = scaler
        self.feature_names = feature_names
        self.explainer = explainer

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

    def generate_explanation(self, features, feature_values, shap_values=None):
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

        # If no specific explanations found, use generic message
        if not explanations:
            return "Transaction pattern analysis indicates risk"

        return "High fraud risk due to: " + ", ".join(explanations)

    def predict(self, transaction_data):
        """
        Main prediction function.
        """
        # Extract features in correct order
        feature_values = [transaction_data.get(f, 0) for f in self.feature_names]
        feature_array = np.array(feature_values).reshape(1, -1)

        # Scale features
        feature_scaled = self.scaler.transform(feature_array)

        # Predict
        probability = self.model.predict_proba(feature_scaled)[0][1]
        prediction = self.model.predict(feature_scaled)[0]

        # Get risk level
        risk_level, action = self.get_risk_level(probability)

        # Generate explanation
        explanation = self.generate_explanation(self.feature_names, feature_values)

        return {
            'fraud_probability': float(probability),
            'prediction': int(prediction),
            'risk_level': risk_level,
            'recommended_action': action,
            'explanation': explanation
        }

# Initialize risk engine
risk_engine = RiskEngine(best_model, scaler, feature_cols)

# Test risk engine on sample transactions
print("\n🧪 Testing Risk Engine:")

# Get a few test samples
test_samples = X_test.iloc[:5]

for i, (_, row) in enumerate(test_samples.iterrows(), 1):
    transaction_dict = row.to_dict()
    result = risk_engine.predict(transaction_dict)

    print(f"\n📝 Transaction {i}:")
    print(f"   Amount: ${transaction_dict.get('transaction_amount', 0):,.2f}")
    print(f"   Fraud Probability: {result['fraud_probability']:.4f}")
    print(f"   Risk Level: {result['risk_level']}")
    print(f"   Action: {result['recommended_action']}")
    print(f"   Explanation: {result['explanation']}")
    print(f"   Actual Label: {y_test.iloc[i-1]}")


# =============================================================================
# 15. SAVE MODEL AND ARTIFACTS
# =============================================================================

print("\n" + "="*50)
print("💾 SAVING MODEL ARTIFACTS")
print("="*50)

# Create models directory if not exists
os.makedirs(MODELS_DIR, exist_ok=True)

# Save best model
model_path = os.path.join(MODELS_DIR, 'fraud_model.pkl')
joblib.dump(best_model, model_path)
print(f"✅ Model saved: {model_path}")

# Save scaler
scaler_path = os.path.join(MODELS_DIR, 'scaler.pkl')
joblib.dump(scaler, scaler_path)
print(f"✅ Scaler saved: {scaler_path}")

# Save feature names
feature_path = os.path.join(MODELS_DIR, 'feature_names.pkl')
joblib.dump(feature_cols, feature_path)
print(f"✅ Feature names saved: {feature_path}")

# Save label encoders from preprocessor
encoder_path = os.path.join(MODELS_DIR, 'label_encoders.pkl')
joblib.dump(preprocessor.label_encoders, encoder_path)
print(f"✅ Label encoders saved: {encoder_path}")

# Save sender and receiver statistics
stats_path = os.path.join(MODELS_DIR, 'profile_stats.pkl')
profile_stats = {
    'sender_stats': feature_engineer.sender_stats,
    'receiver_stats': feature_engineer.receiver_stats
}
joblib.dump(profile_stats, stats_path)
print(f"✅ Profile statistics saved: {stats_path}")

# Save risk engine
risk_engine_path = os.path.join(MODELS_DIR, 'risk_engine.pkl')
joblib.dump(risk_engine, risk_engine_path)
print(f"✅ Risk engine saved: {risk_engine_path}")

# Save model metadata
metadata = {
    'model_name': best_model_name,
    'metrics': results[best_model_name]['metrics'],
    'feature_count': len(feature_cols),
    'training_samples': len(X_train_balanced),
    'test_samples': len(X_test),
    'timestamp': datetime.now().isoformat(),
    'fraud_ratio': float(y.mean()),
    'random_state': RANDOM_STATE
}

metadata_path = os.path.join(MODELS_DIR, 'model_metadata.json')
with open(metadata_path, 'w') as f:
    json.dump(metadata, f, indent=2)
print(f"✅ Metadata saved: {metadata_path}")

print(f"\n📦 All artifacts saved to: {MODELS_DIR}")

# Verify saved files
print("\n📁 Saved Model Files:")
for file in os.listdir(MODELS_DIR):
    file_path = os.path.join(MODELS_DIR, file)
    size_kb = os.path.getsize(file_path) / 1024
    print(f"   {file:30s} ({size_kb:8.2f} KB)")


# =============================================================================
# 16. MODEL LOADING TEST
# =============================================================================

print("\n" + "="*50)
print("🔄 TESTING MODEL LOADING")
print("="*50)

# Load model
loaded_model = joblib.load(model_path)
loaded_scaler = joblib.load(scaler_path)
loaded_features = joblib.load(feature_path)

print("✅ Model loaded successfully")

# Test prediction
test_sample = X_test_scaled[:5]
loaded_pred = loaded_model.predict_proba(test_sample)[:, 1]
original_pred = best_model.predict_proba(test_sample)[:, 1]

print(f"\n📊 Prediction comparison (first 5 samples):")
print(f"   Original: {original_pred}")
print(f"   Loaded:   {loaded_pred}")
print(f"   Match: {np.allclose(original_pred, loaded_pred)}")


# =============================================================================
# 17. SUMMARY
# =============================================================================

print("\n" + "="*70)
print("🎉 FRAUD DETECTION PIPELINE COMPLETE!")
print("="*70)

print(f"\n📊 Final Results:")
print(f"   Best Model: {best_model_name}")
print(f"   F1-Score: {results[best_model_name]['metrics']['F1-Score']:.4f}")
print(f"   ROC-AUC: {results[best_model_name]['metrics']['ROC-AUC']:.4f}")
print(f"   Precision: {results[best_model_name]['metrics']['Precision']:.4f}")
print(f"   Recall: {results[best_model_name]['metrics']['Recall']:.4f}")

print(f"\n📁 Output Files:")
print(f"   Model: {MODELS_DIR}/fraud_model.pkl")
print(f"   Scaler: {MODELS_DIR}/scaler.pkl")
print(f"   Features: {MODELS_DIR}/feature_names.pkl")
print(f"   Encoders: {MODELS_DIR}/label_encoders.pkl")
print(f"   Stats: {MODELS_DIR}/profile_stats.pkl")
print(f"   Risk Engine: {MODELS_DIR}/risk_engine.pkl")
print(f"   Metadata: {MODELS_DIR}/model_metadata.json")

print(f"\n🚀 Next Steps:")
print(f"   1. Start Flask backend: python backend/app.py")
print(f"   2. Open frontend/index.html in browser")
print(f"   3. Test fraud predictions via web UI")

print("\n" + "="*70)
