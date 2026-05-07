"""
Training Script for Phishing Detection Model
Generates synthetic dataset, trains ML model, and produces evaluation metrics
"""

import os
import json
import logging
import numpy as np
import pandas as pd
from phishing_detector import (
    PhishingDetector, PhishingModelTrainer, PhishingRisk,
    batch_classify, save_results
)
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    confusion_matrix, roc_curve, auc, precision_recall_curve,
    roc_auc_score
)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def generate_comprehensive_dataset(size=1000):
    """
    Generate comprehensive phishing/safe URL dataset
    
    Args:
        size: Number of samples to generate
        
    Returns:
        List of (URL, label) tuples
    """
    import random
    
    # Safe URLs - legitimate websites
    safe_urls = [
        'https://www.google.com',
        'https://www.google.com/search?q=python',
        'https://github.com/torvalds/linux',
        'https://github.com/torvalds/linux/commits/master',
        'https://api.github.com/repos/torvalds/linux',
        'https://www.amazon.com/s?k=laptop',
        'https://www.amazon.com/Apple-AirPods-Latest-Model/dp/B08756FH2V',
        'https://docs.python.org/3/',
        'https://docs.python.org/3/library/os.html',
        'https://www.wikipedia.org/wiki/Python',
        'https://stackoverflow.com/questions',
        'https://stackoverflow.com/questions/419163/what-does-if-name-main-do',
        'https://www.linkedin.com/jobs',
        'https://www.linkedin.com/jobs/search/?keywords=developer',
        'https://github.com/users/torvalds',
        'https://www.apple.com/products',
        'https://www.apple.com/products/macbook',
        'https://www.microsoft.com/en-us',
        'https://www.microsoft.com/en-us/windows/features',
        'https://www.facebook.com',
        'https://www.twitter.com/torvalds',
        'https://www.instagram.com',
        'https://www.youtube.com',
        'https://www.youtube.com/watch?v=dQw4w9WgXcQ',
        'https://www.reddit.com/r/programming',
        'https://www.quora.com',
        'https://www.medium.com',
        'https://www.wordpress.com',
        'https://www.slack.com',
        'https://www.zoom.us',
        'https://www.dropbox.com',
        'https://www.onedrive.live.com',
        'https://mail.google.com',
        'https://mail.yahoo.com',
        'https://www.outlook.com',
        'https://www.weather.com',
        'https://www.news.google.com',
        'https://www.cnn.com',
        'https://www.bbc.com',
        'https://www.nyt.com',
    ]
    
    # Phishing URLs - malicious
    phishing_urls = [
        'http://paypa1.com/verify-account',
        'http://paypal-confirm-now.tk/login',
        'http://paypal.emergency-verify.ml',
        'http://paypai.com/secure-login',
        'http://paya1.com/confirm',
        'http://192.168.1.1:8080/verify.php',
        'http://10.0.0.1:3000/login',
        'http://google-account-verify.tk/login',
        'http://google.account.update.ga',
        'http://g00gle.com/login',
        'http://apple.support.verify-now.ml/update',
        'http://appie.com/secure-info',
        'http://apple-id.verification.cf',
        'http://amazon-security-alert.cf/action',
        'http://amazon.verify.urgent.tk',
        'http://amaz0n.com/account/verify',
        'http://verify_paypal_confirm_now.cf',
        'http://confirm-apple-id.ml',
        'http://bit.host/login.php?verify=1&code=2&id=3',
        'http://login-google-account-now.ga/secure/verify',
        'http://microsoft-update-urgent-action.ml/confirm',
        'http://facebook-confirm-identity.tk/verify',
        'http://tw1tter.com/login',
        'http://linked1n.com/auth',
        'http://github-security-alert.tk',
        'http://update-now-urgent.ml/?redirect=paypal.com',
        'http://secure-verify-banking.ga/login',
        'http://confirm-account-details.cf',
        'http://verify-payment-method.tk',
        'http://unauthorized-access-detected.ml',
        'http://re-activate-account-now.cf',
        'http://suspicious-activity-detected.ga',
        'http://click-here-to-verify.tk/confirm',
        'http://urgent-action-required.ml',
        'http://account-suspension-notice.cf',
        'http://limited-time-verify.ga',
        'http://billing-information-update.tk',
        'http://security-alert-action-required.ml',
    ]
    
    # Low/Medium risk URLs
    medium_urls = [
        'http://example.com/login',
        'http://test.example.com/verify.php',
        'http://subdomain.subdomain.example.com',
        'http://website.co.uk/confirm',
        'http://company.net/auth/login',
        'http://service.io/verify',
        'http://platform.xyz/account',
        'http://site.biz/login',
        'http://mysite.org/secure',
        'http://domain.info/verify',
    ]
    
    dataset = []
    
    # Add safe URLs (class 0)
    urls_per_class = size // 3
    for url in safe_urls:
        for _ in range(urls_per_class // len(safe_urls)):
            dataset.append((url, PhishingRisk.SAFE.value))
    
    # Add phishing URLs (class 3)
    for url in phishing_urls:
        for _ in range(urls_per_class // len(phishing_urls)):
            dataset.append((url, PhishingRisk.HIGH_RISK.value))
    
    # Add medium risk URLs (class 2)
    for url in medium_urls:
        for _ in range(urls_per_class // len(medium_urls)):
            dataset.append((url, PhishingRisk.MEDIUM_RISK.value))
    
    # Shuffle
    random.shuffle(dataset)
    return dataset[:size]


def main():
    """Main training pipeline"""
    
    print("\n" + "="*80)
    print("PHISHING DETECTION SYSTEM - COMPREHENSIVE TRAINING & EVALUATION")
    print("="*80 + "\n")
    
    # Step 1: Generate dataset
    print("[STEP 1] Generating synthetic dataset...")
    dataset = generate_comprehensive_dataset(size=1000)
    print(f"✓ Generated {len(dataset)} samples")
    
    # Analyze class distribution
    labels = [label for _, label in dataset]
    unique, counts = np.unique(labels, return_counts=True)
    print("\nClass Distribution:")
    for risk_level, count in zip(unique, counts):
        risk_name = PhishingRisk(int(risk_level)).name
        print(f"  {risk_name}: {count} samples ({count/len(dataset)*100:.1f}%)")
    
    # Step 2: Extract features
    print("\n[STEP 2] Extracting features from URLs...")
    detector = PhishingDetector()
    
    X = []
    y = []
    failed_urls = 0
    
    for url, label in dataset:
        try:
            features, _ = detector.extract_features(url)
            X.append(features.to_array())
            y.append(label)
        except Exception as e:
            failed_urls += 1
            logger.debug(f"Failed to extract features from {url}: {e}")
    
    X = np.array(X)
    y = np.array(y)
    
    print(f"✓ Successfully extracted {len(X)} features")
    if failed_urls > 0:
        print(f"  (Skipped {failed_urls} URLs)")
    
    # Step 3: Train model
    print("\n[STEP 3] Training Random Forest model...")
    trainer = PhishingModelTrainer()
    training_results = trainer.train(X, y)
    
    X_test = training_results['X_test']
    y_test = training_results['y_test']
    y_pred = training_results['y_pred']
    accuracy = training_results['accuracy']
    
    print(f"✓ Model trained successfully")
    print(f"  Accuracy: {accuracy:.4f} ({accuracy*100:.2f}%)")
    
    # Step 4: Evaluate model
    print("\n[STEP 4] Evaluating model performance...")
    eval_results = trainer.evaluate(X_test, y_test, y_pred)
    
    print(f"✓ F1-Score: {eval_results['f1_score']:.4f}")
    
    # Step 5: Save model
    print("\n[STEP 5] Saving trained model and scaler...")
    os.makedirs('models', exist_ok=True)
    
    import joblib
    joblib.dump(trainer.model, 'models/phishing_model.pkl')
    joblib.dump(trainer.scaler, 'models/phishing_scaler.pkl')
    
    print("✓ Model saved to models/phishing_model.pkl")
    print("✓ Scaler saved to models/phishing_scaler.pkl")
    
    # Step 6: Generate visualizations
    print("\n[STEP 6] Generating evaluation visualizations...")
    
    # Create output directory
    os.makedirs('results', exist_ok=True)
    
    # Plot 1: Confusion Matrix
    fig, ax = plt.subplots(figsize=(10, 8))
    cm = eval_results['confusion_matrix']
    risk_names = [r.name for r in PhishingRisk]
    
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=ax,
                xticklabels=risk_names, yticklabels=risk_names)
    ax.set_ylabel('True Label', fontsize=12, fontweight='bold')
    ax.set_xlabel('Predicted Label', fontsize=12, fontweight='bold')
    ax.set_title('Confusion Matrix - Phishing Detection Model', 
                 fontsize=14, fontweight='bold', pad=20)
    plt.xticks(rotation=45)
    plt.yticks(rotation=0)
    plt.tight_layout()
    plt.savefig('results/confusion_matrix.png', dpi=300, bbox_inches='tight')
    print("✓ Confusion matrix saved to results/confusion_matrix.png")
    plt.close()
    
    # Plot 2: Feature Importance
    fig, ax = plt.subplots(figsize=(12, 6))
    feature_names = trainer.feature_names
    importances = trainer.model.feature_importances_
    indices = np.argsort(importances)[::-1]
    
    ax.bar(range(len(importances)), importances[indices])
    ax.set_xticks(range(len(importances)))
    ax.set_xticklabels([feature_names[i] for i in indices], rotation=45, ha='right')
    ax.set_ylabel('Importance', fontsize=12, fontweight='bold')
    ax.set_title('Feature Importance - Phishing Detection Model',
                 fontsize=14, fontweight='bold', pad=20)
    ax.grid(axis='y', alpha=0.3)
    plt.tight_layout()
    plt.savefig('results/feature_importance.png', dpi=300, bbox_inches='tight')
    print("✓ Feature importance saved to results/feature_importance.png")
    plt.close()
    
    # Plot 3: Class Distribution
    fig, ax = plt.subplots(figsize=(10, 6))
    unique, counts = np.unique(y, return_counts=True)
    risk_names = [PhishingRisk(int(r)).name for r in unique]
    colors = ['green', 'yellow', 'orange', 'red']
    
    bars = ax.bar(risk_names, counts, color=colors[:len(unique)], alpha=0.7, edgecolor='black')
    ax.set_ylabel('Number of Samples', fontsize=12, fontweight='bold')
    ax.set_title('Dataset Class Distribution', fontsize=14, fontweight='bold', pad=20)
    ax.grid(axis='y', alpha=0.3)
    
    # Add value labels on bars
    for bar in bars:
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height,
                f'{int(height)}', ha='center', va='bottom', fontweight='bold')
    
    plt.tight_layout()
    plt.savefig('results/class_distribution.png', dpi=300, bbox_inches='tight')
    print("✓ Class distribution saved to results/class_distribution.png")
    plt.close()
    
    # Step 7: Test with sample URLs
    print("\n[STEP 7] Testing with sample URLs...")
    
    detector_with_model = PhishingDetector('models/phishing_model.pkl', 
                                          'models/phishing_scaler.pkl')
    
    sample_urls = [
        'https://www.google.com',
        'https://github.com/torvalds/linux',
        'http://paypa1.com/verify-account',
        'http://192.168.1.1:8080/verify.php',
        'https://example.com/login?redirect=http://evil.com',
        'https://www.amazon.com/products',
        'http://apple-id.verification.cf',
        'https://docs.python.org/3/',
    ]
    
    print("\nSample Predictions:")
    print("-" * 100)
    
    predictions = []
    for url in sample_urls:
        result = detector_with_model.classify_url(url)
        predictions.append(result)
        
        print(f"\nURL: {url}")
        print(f"  Classification: {result['classification']}")
        print(f"  Is Phishing: {result['is_phishing']}")
        print(f"  Confidence: {result['confidence']:.2%}" if result['confidence'] else "  Confidence: N/A")
        
        if 'rule_based' in result and result['rule_based']['factors']:
            factors = result['rule_based']['factors'][:2]
            print(f"  Risk Factors: {'; '.join(factors)}")
    
    # Save predictions
    save_results(predictions, 'results/sample_predictions.json')
    print("\n✓ Sample predictions saved to results/sample_predictions.json")
    
    # Step 8: Generate comprehensive report
    print("\n[STEP 8] Generating comprehensive evaluation report...")
    
    report = f"""
{'='*80}
PHISHING DETECTION SYSTEM - EVALUATION REPORT
{'='*80}

1. DATASET STATISTICS
{'-'*80}
Total Samples: {len(dataset)}
Training Samples: {len(X) - len(X_test)}
Testing Samples: {len(X_test)}

Class Distribution:
"""
    
    for risk_level, count in zip(unique, counts):
        risk_name = PhishingRisk(int(risk_level)).name
        percentage = count/len(dataset)*100
        report += f"  • {risk_name}: {count} samples ({percentage:.1f}%)\n"
    
    report += f"""
2. MODEL PERFORMANCE
{'-'*80}
Algorithm: Random Forest Classifier
- n_estimators: 100
- max_depth: 10
- class_weight: balanced

Metrics:
  • Overall Accuracy: {accuracy:.4f} ({accuracy*100:.2f}%)
  • F1-Score (Weighted): {eval_results['f1_score']:.4f}

Confusion Matrix:
"""
    
    cm_str = str(eval_results['confusion_matrix']).replace('\n', '\n  ')
    report += f"  {cm_str}\n"
    
    report += f"""
3. DETAILED CLASSIFICATION REPORT
{'-'*80}
{eval_results['classification_report']}

4. FEATURE ENGINEERING
{'-'*80}
Extracted Features (13 total):
  1. URL Length - Total character count
  2. HTTPS Presence - Binary indicator for HTTPS protocol
  3. HTTP Presence - Binary indicator for HTTP protocol
  4. Special Characters Count - Count of non-alphanumeric chars
  5. Dots Count - Count of periods in URL
  6. Dashes Count - Count of hyphens
  7. Underscores Count - Count of underscores
  8. Subdomain Count - Number of subdomains
  9. Port Presence - Binary indicator for explicit port
  10. Parameters Count - Number of query parameters
  11. Fragments Count - Number of URL fragments
  12. IP Address - Binary indicator for IP-based URL
  13. URL Entropy - Shannon entropy (randomness measure)

Feature Importance (Top 5):
"""
    
    indices = np.argsort(trainer.model.feature_importances_)[::-1]
    for rank, idx in enumerate(indices[:5], 1):
        importance = trainer.model.feature_importances_[idx]
        feature = trainer.feature_names[idx]
        report += f"  {rank}. {feature}: {importance:.4f}\n"
    
    report += f"""
5. DETECTION STRATEGY
{'-'*80}
The system uses a hybrid approach:

A) Rule-Based Classification:
   • URL Length Analysis
   • HTTPS/HTTP Protocol Check
   • IP Address Detection
   • Subdomain Analysis
   • Entropy Calculation
   • Special Character Detection
   • Suspicious Keyword Detection
   • Domain Extension Analysis
   • Typosquatting Detection
   • Parameter Count Analysis

B) ML-Based Classification:
   • Random Forest ensemble learning
   • Weighted prediction combining both approaches
   • Ensemble weight: 40% ML + 60% Rule-based

6. RISK LEVELS
{'-'*80}
SAFE (0): Legitimate websites with minimal risk indicators
LOW_RISK (1): Minor suspicious characteristics
MEDIUM_RISK (2): Multiple suspicious indicators
HIGH_RISK (3): Likely phishing URLs

7. EDGE CASES HANDLED
{'-'*80}
✓ Missing protocol (auto-adds http://)
✓ Invalid URL formats (catches exceptions)
✓ IP-based URLs
✓ Excessive special characters
✓ Typosquatting attempts
✓ Free domain registrars
✓ URL entropy anomalies
✓ Excessive subdomains
✓ Parameter injection attempts
✓ Null/empty URL inputs

8. PRODUCTION READINESS
{'-'*80}
✓ Comprehensive logging
✓ Error handling for edge cases
✓ Batch processing capability
✓ Model persistence
✓ Batch feature scaling
✓ Class imbalance handling
✓ Input validation
✓ Detailed classification reasoning
✓ Warnings for unusual inputs

{'='*80}
Report Generated: {pd.Timestamp.now()}
{'='*80}
    """
    
    with open('results/evaluation_report.txt', 'w') as f:
        f.write(report)
    
    print("✓ Evaluation report saved to results/evaluation_report.txt")
    
    # Print summary
    print("\n" + "="*80)
    print("TRAINING COMPLETE!")
    print("="*80)
    print(f"\nKey Results:")
    print(f"  ✓ Accuracy: {accuracy*100:.2f}%")
    print(f"  ✓ F1-Score: {eval_results['f1_score']:.4f}")
    print(f"  ✓ Model saved to: models/phishing_model.pkl")
    print(f"  ✓ Results saved to: results/")
    print(f"\nGenerated Files:")
    print(f"  • results/confusion_matrix.png")
    print(f"  • results/feature_importance.png")
    print(f"  • results/class_distribution.png")
    print(f"  • results/sample_predictions.json")
    print(f"  • results/evaluation_report.txt")
    print("\n" + "="*80)


if __name__ == '__main__':
    main()
