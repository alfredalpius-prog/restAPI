from flask import Flask, request, jsonify
import mysql.connector 
from mysql.connector import Error   
from werkzeug.security import generate_password_hash, check_password_hash
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from datetime import timedelta

app = Flask(__name__)
app.config['JWT_SECRET_KEY'] = 'your_jwt_secret_key' 
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(minutes=15)
jwt = JWTManager(app) 

db_config = {
    'host': 'localhost',
    'user': 'root',
    'password': '',
    'database': 'users' 
} 

def get_db():
    try:
        return mysql.connector.connect(**db_config)
    except Error as e:
        print(f"DB error: {e}")
        return None 

@app.route('/users', methods=['POST'])
@jwt_required()
def create_user():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    name = data.get('name')
    email = data.get('email')
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    hashed = generate_password_hash(password)
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO users (username, password, name, email) VALUES (%s, %s, %s, %s)", (username, hashed, name, email))
    conn.commit()
    user_id = cursor.lastrowid
    cursor.close()
    conn.close()
    return jsonify({"id": user_id, "username": username, "name": name, "email": email}), 201

@app.route('/users', methods=['GET'])
@jwt_required()
def get_users():
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id, username, name, email FROM users")
    users = cursor.fetchall()
    cursor.close()
    conn.close()
    return jsonify(users)

@app.route('/users/<int:user_id>', methods=['GET'])
@jwt_required()
def get_user(user_id):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    cursor.close()
    conn.close()
    return jsonify(user) if user else (jsonify({"error": "User not found"}), 404)

@app.route('/users/<int:user_id>', methods=['PUT'])
@jwt_required()
def update_user(user_id):
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    name = data.get('name') 
    email = data.get('email')
    hashed = generate_password_hash(password) if password else None
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET username = %s, password = %s, name = %s, email = %s WHERE id = %s", (username, hashed, name, email, user_id))
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({"id": user_id, "username": username, "name": name, "email": email}), 200

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
    user = cursor.fetchone()
    cursor.close()
    conn.close()
    if not user or not check_password_hash(user['password'], password):
        return jsonify({'error': 'Invalid credentials'}), 401
    del user['password']
    token = create_access_token(identity=username)
    return jsonify(access_token=token), 200

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    name = data.get('name')  
    email = data.get('email')  
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    hashed = generate_password_hash(password)
    conn = get_db()
    if not conn:
        return jsonify({'error': 'DB failed'}), 500
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE username = %s", (username,))
    if cursor.fetchone():
        cursor.close()
        conn.close()
        return jsonify({'error': 'User exists'}), 409
    cursor.execute("INSERT INTO users (username, password, name, email) VALUES (%s, %s, %s, %s)", (username, hashed, name, email))
    conn.commit()
    user_id = cursor.lastrowid
    cursor.close()
    conn.close()
    return jsonify({"id": user_id, "username": username, "name": name, "email": email}), 201

if __name__ == "__main__": 
    app.run(debug=True, port=3000)