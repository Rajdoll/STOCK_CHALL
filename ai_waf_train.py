import os
import json
import re
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.metrics import classification_report, accuracy_score
from sklearn.naive_bayes import MultinomialNB
from sklearn.svm import SVC
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import (
    BaggingClassifier,
    AdaBoostClassifier,
    RandomForestClassifier,
    StackingClassifier,
)
import joblib

df = pd.read_csv("sample.csv") 

df = df.dropna(subset=["payload", "is_malicious"])
df['payload'] = df['payload'].astype(str).fillna('')
df = df[df['payload'] != '']
df = df.drop_duplicates(subset=['payload'])

# Custom tokenization function to capture SQL injection patterns
def custom_tokenizer(text):
    # Split into alphanumerics or individual special characters for SQL meta symbols
    return re.findall(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]", text)

# Initialize the Count Vectorizer (Bag of Words) with custom tokenizer and n-grams
count_vectorizer = CountVectorizer(min_df=1, tokenizer=custom_tokenizer, ngram_range=(1, 3))

# Load additional SQLi payloads from SQLiV5 dataset when available
sqliv5_path = Path("sql.json")
if sqliv5_path.exists():
    with sqliv5_path.open("r", encoding="utf-8") as f:
        raw_sqliv5 = json.load(f)
    sqliv5_payloads = [
        entry.get("pattern") or entry.get("payload")
        for entry in raw_sqliv5
        if isinstance(entry, dict) and (entry.get("pattern") or entry.get("payload"))
    ]
    if sqliv5_payloads:
        df_sqliv5 = pd.DataFrame(
            {"payload": sqliv5_payloads, "is_malicious": 1}
        )
        df = (
            pd.concat([df, df_sqliv5], ignore_index=True)
            .dropna(subset=["payload"])
            .reset_index(drop=True)
        )
        df["payload"] = df["payload"].astype(str)
        df = df.drop_duplicates(subset=["payload"]).reset_index(drop=True)

# 2️⃣ 데이터 분리
# Transform the 'payload' column
X = count_vectorizer.fit_transform(df['payload'])

# Define the target variable
y = df['is_malicious']

# 4️⃣ 데이터셋 분리
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# Initialize the Naive Bayes classifier
nb_classifier = MultinomialNB()

# Train the classifier
nb_classifier.fit(X_train, y_train)

# Make predictions on the test set
y_pred = nb_classifier.predict(X_test)

# Evaluate the classifier
accuracy = accuracy_score(y_test, y_pred)
report = classification_report(y_test, y_pred)

print(f'Accuracy: {accuracy}')
print('Classification Report:')
print(report)


# Initialize the classifiers
svm_classifier = SVC()
logistic_regression_classifier = LogisticRegression(max_iter=1000)
decision_tree_classifier = DecisionTreeClassifier()

# Train the classifiers
svm_classifier.fit(X_train, y_train)
logistic_regression_classifier.fit(X_train, y_train)
decision_tree_classifier.fit(X_train, y_train)

# Make predictions on the test set
y_pred_svm = svm_classifier.predict(X_test)
y_pred_logistic = logistic_regression_classifier.predict(X_test)
y_pred_tree = decision_tree_classifier.predict(X_test)

# Evaluate the classifiers
accuracy_svm = accuracy_score(y_test, y_pred_svm)
accuracy_logistic = accuracy_score(y_test, y_pred_logistic)
accuracy_tree = accuracy_score(y_test, y_pred_tree)

report_svm = classification_report(y_test, y_pred_svm)
report_logistic = classification_report(y_test, y_pred_logistic)
report_tree = classification_report(y_test, y_pred_tree)

print(f'SVM Accuracy: {accuracy_svm}')
print('SVM Classification Report:')
print(report_svm)

print(f'Logistic Regression Accuracy: {accuracy_logistic}')
print('Logistic Regression Classification Report:')
print(report_logistic)

print(f'Decision Tree Accuracy: {accuracy_tree}')
print('Decision Tree Classification Report:')
print(report_tree)

# Bagging
bagging_classifier = BaggingClassifier(estimator=DecisionTreeClassifier(), n_estimators=50, random_state=42)
bagging_classifier.fit(X_train, y_train)
y_pred_bagging = bagging_classifier.predict(X_test)
accuracy_bagging = accuracy_score(y_test, y_pred_bagging)
report_bagging = classification_report(y_test, y_pred_bagging)

print(f'Bagging Accuracy: {accuracy_bagging}')
print('Bagging Classification Report:')
print(report_bagging)

# Boosting (AdaBoost)
boosting_classifier = AdaBoostClassifier(estimator=DecisionTreeClassifier(), n_estimators=50, random_state=42)
boosting_classifier.fit(X_train, y_train)
y_pred_boosting = boosting_classifier.predict(X_test)
accuracy_boosting = accuracy_score(y_test, y_pred_boosting)
report_boosting = classification_report(y_test, y_pred_boosting)

print(f'Boosting Accuracy: {accuracy_boosting}')
print('Boosting Classification Report:')
print(report_boosting)

# Random Forest
random_forest_classifier = RandomForestClassifier(n_estimators=100, random_state=42)
random_forest_classifier.fit(X_train, y_train)
y_pred_rf = random_forest_classifier.predict(X_test)
accuracy_rf = accuracy_score(y_test, y_pred_rf)
report_rf = classification_report(y_test, y_pred_rf)

print(f'Random Forest Accuracy: {accuracy_rf}')
print('Random Forest Classification Report:')
print(report_rf)

# Stacking
estimators = [
    ('rf', RandomForestClassifier(n_estimators=50, random_state=42)),
    ('svr', SVC(probability=True, random_state=42))
]
stacking_classifier = StackingClassifier(estimators=estimators, final_estimator=LogisticRegression())
stacking_classifier.fit(X_train, y_train)
y_pred_stacking = stacking_classifier.predict(X_test)
accuracy_stacking = accuracy_score(y_test, y_pred_stacking)
report_stacking = classification_report(y_test, y_pred_stacking)

print(f'Stacking Accuracy: {accuracy_stacking}')
print('Stacking Classification Report:')
print(report_stacking)

# SQL injection examples
sql_injections = [
    'verve',
    'helllo chouaib',
    'username',
    'password',
    'bounjour',
    "1' OR '1'='1",
    "1' OR '1'='1' --",
    "1' OR '1'='1' ({",
    "1' OR '1'='1' /*",
    "1' OR '1'='1' #",
    "1' OR '1'='1' AND '1'='1",
    "1' OR '1'='1' AND '1'='2",
    "1' OR '1'='1' UNION SELECT NULL, NULL",
    "1' OR '1'='1' UNION SELECT username, password FROM users",
    "1' OR '1'='1' UNION SELECT table_name, column_name FROM information_schema.columns"
]

# Transform the SQL injections using the vectorizer
sql_injections_vectorized = count_vectorizer.transform(sql_injections).toarray()

# Predict using the Naive Bayes model
predictions = nb_classifier.predict(sql_injections_vectorized)

# Print the predictions
for i, sql in enumerate(sql_injections):
    print(f"SQL Injection: {sql} -> Prediction: {predictions[i]}")


# 7️⃣ 모델 및 벡터라이저 저장
joblib.dump(nb_classifier, "ai_waf_model.pkl")
joblib.dump(count_vectorizer, "tfidf_vectorizer.pkl")

print("\n✅ Success")
