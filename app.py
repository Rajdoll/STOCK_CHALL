from flask import Flask, request, jsonify, abort, render_template_string
import joblib
import os
import pymysql
import secrets
import string
import re

# Custom tokenization function to capture SQL injection patterns
def custom_tokenizer(text):
    # Split into words or single non-word characters to surface SQL meta characters
    return re.findall(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]", text)

clf = joblib.load("ai_waf_model.pkl")
vectorizer = joblib.load("tfidf_vectorizer.pkl")

app = Flask(__name__)

@app.before_request
def ai_waf():
    print("AI_WAF!! start")
    all_params = request.values.to_dict()

    for key, value in all_params.items() :
        print(f"{value=}")
        X_tfidf = vectorizer.transform([value])
        pred = clf.predict(X_tfidf)
        if pred[0] == 1:
            abort(403, description="Blocked by AI-WAF")


# 간단한 템플릿
login_page = """
<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>This login page is guarded by AI</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        :root {
            color-scheme: light dark;
            font-size: 16px;
            font-family: "Segoe UI", Tahoma, Geneva, Verdana, sans-serif;
        }

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            background: radial-gradient(circle at top, #f3f6ff 0%, #c7d3ff 40%, #101529 100%);
            color: #1a2130;
            padding: 2rem;
        }

        .page {
            width: min(420px, 100%);
            background: rgba(255, 255, 255, 0.9);
            backdrop-filter: blur(8px);
            border-radius: 18px;
            box-shadow: 0 18px 45px rgba(7, 17, 43, 0.25);
            overflow: hidden;
        }

        .hero {
            padding: 2.5rem 2rem 1.5rem;
            background: linear-gradient(135deg, rgba(41, 69, 192, 0.9), rgba(15, 17, 68, 0.95));
            color: #f7f9ff;
            text-align: center;
        }

        .hero h1 {
            margin: 0;
            font-size: 1.65rem;
            line-height: 1.3;
            letter-spacing: 0.02em;
        }

        .hero p {
            margin: 0.75rem 0 0;
            font-size: 0.95rem;
            opacity: 0.85;
        }

        .card {
            padding: 2rem;
        }

        .label {
            display: block;
            margin-bottom: 0.4rem;
            font-weight: 600;
            font-size: 0.9rem;
        }

        .input {
            width: 100%;
            padding: 0.85rem 1rem;
            margin-bottom: 1rem;
            border: 1px solid rgba(27, 33, 47, 0.12);
            border-radius: 12px;
            background-color: rgba(248, 250, 255, 0.9);
            color: inherit;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }

        .input:focus {
            outline: none;
            border-color: rgba(47, 86, 217, 0.9);
            box-shadow: 0 0 0 4px rgba(47, 86, 217, 0.15);
        }

        .button {
            width: 100%;
            padding: 0.9rem 1rem;
            border: none;
            border-radius: 12px;
            background: linear-gradient(135deg, #2f56d9, #5866ff);
            color: white;
            font-weight: 600;
            font-size: 1rem;
            cursor: pointer;
            transition: transform 0.15s ease, box-shadow 0.15s ease;
        }

        .button:hover {
            transform: translateY(-1px);
            box-shadow: 0 12px 20px rgba(47, 86, 217, 0.25);
        }

        .meta {
            margin-top: 1.5rem;
            font-size: 0.85rem;
            color: rgba(26, 33, 48, 0.7);
            text-align: center;
        }

        .alert {
            margin-bottom: 1rem;
            padding: 0.85rem 1rem;
            border-radius: 10px;
            background-color: rgba(47, 86, 217, 0.12);
            color: rgba(15, 25, 66, 0.95);
            font-size: 0.9rem;
            text-align: center;
        }

        @media (prefers-color-scheme: dark) {
            body {
                background: radial-gradient(circle at top, #101529 0%, #060810 100%);
                color: #eef2ff;
            }

            .page {
                background: rgba(11, 16, 29, 0.85);
                box-shadow: 0 18px 45px rgba(2, 6, 18, 0.6);
            }

            .input {
                background-color: rgba(13, 24, 52, 0.85);
                border-color: rgba(108, 117, 148, 0.4);
            }

            .meta {
                color: rgba(220, 227, 255, 0.65);
            }

            .alert {
                background-color: rgba(52, 82, 196, 0.2);
                color: rgba(223, 229, 255, 0.95);
            }
        }
    </style>
</head>
<body>
    <div class="page">
        <header class="hero">
            <h1>This login page is guarded by AI</h1>
            <p>Please authenticate to convince the defense systems you belong here.</p>
        </header>
        <main class="card">
            {% if message %}
            <div class="alert">{{ message }}</div>
            {% endif %}
            <form method="post" class="form">
                <label class="label" for="username">Username</label>
                <input class="input" id="username" type="text" name="username" placeholder="Enter your username" required/>

                <label class="label" for="password">Password</label>
                <input class="input" id="password" type="password" name="password" placeholder="Enter your password" required/>

                <button class="button" type="submit">Access Secure Area</button>
            </form>
            <p class="meta">Unauthorized access attempts will alert the AI sentinel immediately.</p>
        </main>
    </div>
</body>
</html>
"""

forbidden_page = """
<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Access Denied by AI Defense</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        :root {
            color-scheme: light dark;
            font-size: 16px;
            font-family: "Segoe UI", Tahoma, Geneva, Verdana, sans-serif;
        }

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            background: radial-gradient(circle at top, #ffd6de 0%, #94495f 45%, #230a16 100%);
            color: #1f0b0f;
            padding: 2rem;
        }

        .panel {
            width: min(480px, 100%);
            background: rgba(255, 255, 255, 0.92);
            backdrop-filter: blur(9px);
            border-radius: 22px;
            box-shadow: 0 20px 50px rgba(53, 17, 32, 0.35);
            overflow: hidden;
        }

        .header {
            padding: 2.5rem 2rem 1.5rem;
            background: linear-gradient(145deg, rgba(201, 76, 121, 0.92), rgba(140, 28, 54, 0.96));
            color: #fff4f7;
            text-align: center;
        }

        .header h1 {
            margin: 0;
            font-size: 1.8rem;
            letter-spacing: 0.03em;
        }

        .header p {
            margin: 0.75rem 0 0;
            font-size: 1rem;
            opacity: 0.85;
        }

        .body {
            padding: 2rem;
        }

        .badge {
            display: inline-block;
            padding: 0.4rem 0.9rem;
            margin-bottom: 1rem;
            border-radius: 999px;
            background-color: rgba(213, 49, 90, 0.12);
            color: rgba(86, 16, 33, 0.95);
            font-weight: 600;
            font-size: 0.85rem;
            letter-spacing: 0.06em;
        }

        .message {
            font-size: 1rem;
            margin: 0 0 1.5rem;
            line-height: 1.6;
            color: rgba(47, 19, 29, 0.95);
        }

        .hint {
            margin: 0;
            font-size: 0.9rem;
            color: rgba(47, 19, 29, 0.7);
        }

        .actions {
            margin-top: 1.75rem;
            display: flex;
            gap: 1rem;
            flex-wrap: wrap;
        }

        .button {
            flex: 1 1 140px;
            text-decoration: none;
            text-align: center;
            padding: 0.85rem 1rem;
            border-radius: 12px;
            font-weight: 600;
            color: #fff;
            background: linear-gradient(135deg, #c94c79, #f1668f);
            box-shadow: 0 12px 24px rgba(201, 76, 121, 0.3);
            transition: transform 0.15s ease, box-shadow 0.15s ease;
        }

        .button:hover {
            transform: translateY(-1px);
            box-shadow: 0 15px 28px rgba(201, 76, 121, 0.35);
        }

        @media (prefers-color-scheme: dark) {
            body {
                background: radial-gradient(circle at top, #2b0e1b 0%, #16050d 100%);
                color: #ffe3ec;
            }

            .panel {
                background: rgba(36, 17, 27, 0.88);
                box-shadow: 0 20px 50px rgba(6, 2, 4, 0.7);
            }

            .badge {
                background-color: rgba(247, 102, 143, 0.18);
                color: rgba(255, 204, 218, 0.95);
            }

            .message, .hint {
                color: rgba(255, 211, 225, 0.78);
            }
        }
    </style>
</head>
<body>
    <section class="panel">
        <header class="header">
            <h1>Access Blocked</h1>
            <p>The AI defense grid detected a suspicious request.</p>
        </header>
        <div class="body">
            <span class="badge">HTTP 403</span>
            <p class="message">{{ message }}</p>
            <p class="hint">If you believe this was a mistake, sanitize your input or contact the challenge operator.</p>
            <div class="actions">
                <a class="button" href="/">Return to Login</a>
            </div>
        </div>
    </section>
</body>
</html>
"""

# DB 초기화
def init_db():
    db_host = os.environ.get("DB_HOST", "ai-waf-db")
    db_port = int(os.environ.get("DB_PORT", "3306"))
    db_user = os.environ.get("DB_USER", "root")
    db_password = os.environ.get("DB_PASSWORD", "")
    db_name = os.environ.get("DB_NAME", "aiwaf")

    admin_username = os.environ.get("DEFAULT_ADMIN_USERNAME", "admin")
    # Generate a strong default admin password for fresh databases
    alphabet = string.ascii_letters + string.digits
    admin_password = "".join(secrets.choice(alphabet) for _ in range(100))

    # Ensure database exists before connecting with schema-specific operations
    server_conn = pymysql.connect(
        host=db_host,
        port=db_port,
        user=db_user,
        password=db_password,
        charset="utf8mb4",
        autocommit=True,
    )
    with server_conn.cursor() as cursor:
        cursor.execute(
            f"CREATE DATABASE IF NOT EXISTS `{db_name}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci"
        )
    server_conn.close()

    conn = pymysql.connect(
        host=db_host,
        port=db_port,
        user=db_user,
        password=db_password,
        database=db_name,
        charset="utf8mb4",
        autocommit=True,
    )

    with conn.cursor() as cursor:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(255) UNIQUE,
                password VARCHAR(255)
            )
            """
        )
        cursor.execute(
            "INSERT IGNORE INTO users (username, password) VALUES (%s, %s)",
            (admin_username, admin_password),
        )

    conn.close()


def get_db_connection():
    db_host = os.environ.get("DB_HOST", "ai-waf-db")
    db_port = int(os.environ.get("DB_PORT", "3306"))
    db_user = os.environ.get("DB_USER", "root")
    db_password = os.environ.get("DB_PASSWORD", "")
    db_name = os.environ.get("DB_NAME", "aiwaf")

    return pymysql.connect(
        host=db_host,
        port=db_port,
        user=db_user,
        password=db_password,
        database=db_name,
        charset="utf8mb4",
        autocommit=True,
    )

@app.route('/', methods=['GET', 'POST'])
def login():
    print("test login")
    message = ''
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db_connection()
        c = conn.cursor()
        query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"

        #print(query)
        try :
            c.execute(query)
        except :
            abort(500, description="query error!")

        result = c.fetchone()
        conn.close()

        if result:
            flag_value = os.environ.get("FLAG", "FLAG_NOT_SET_NNN")
            message = (
                f"Login successful! Welcome back, {result[1]}. "
                f"Here is your flag: {flag_value}"
            )
        else:
            message = 'Login failed. Please try again.'

    return render_template_string(login_page, message=message)

@app.errorhandler(403)
def handle_forbidden(error):
    description = getattr(error, "description", "The AI has refused your access attempt.")
    return render_template_string(forbidden_page, message=description), 403

if __name__ == '__main__':
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
    #app.run(host="0.0.0.0", port=5000, debug=False)
