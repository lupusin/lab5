from flask import Flask, render_template, request, redirect, url_for, session
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import psycopg2
from psycopg2.extras import RealDictCursor
import os

from dotenv import load_dotenv

# Загрузка переменных из .env файла
load_dotenv()

# Инициализация приложения Flask
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')

# Настройки подключения к PostgreSQL
DB_CONFIG = {
    'dbname': 'lab5',
    'user': 'postgres',
    'password': 'postgres',
    'host': 'localhost',
    'port': '5432'
}

# Инициализация Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'


# Класс пользователя на основе UserMixin
class User(UserMixin):
    def __init__(self, id, email, password, name):
        self.id = id
        self.email = email
        self.password = password
        self.name = name


# Функции для работы с базой данных
def get_db_connection():
    """Создание подключения к базе данных"""
    conn = psycopg2.connect(**DB_CONFIG)
    return conn


def init_db():
    """Инициализация базы данных и создание таблицы пользователей"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    # Создание таблицы пользователей
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            email VARCHAR(100) UNIQUE NOT NULL,
            password VARCHAR(225) NOT NULL,
            name VARCHAR(100) NOT NULL
        )
    ''')
    
    conn.commit()
    cur.close()
    conn.close()


def get_user_by_id(user_id):
    """Получение пользователя по ID"""
    conn = get_db_connection()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    
    cur.execute('SELECT * FROM users WHERE id = %s', (user_id,))
    user_data = cur.fetchone()
    
    cur.close()
    conn.close()
    
    if user_data:
        return User(
            id=user_data['id'],
            email=user_data['email'],
            password=user_data['password'],
            name=user_data['name']
        )
    return None


def get_user_by_email(email):
    """Получение пользователя по email"""
    conn = get_db_connection()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    
    cur.execute('SELECT * FROM users WHERE email = %s', (email,))
    user_data = cur.fetchone()
    
    cur.close()
    conn.close()
    
    if user_data:
        return User(
            id=user_data['id'],
            email=user_data['email'],
            password=user_data['password'],
            name=user_data['name']
        )
    return None


def create_user(name, email, password):
    """Создание нового пользователя"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        cur.execute(
            'INSERT INTO users (name, email, password) VALUES (%s, %s, %s)',
            (name, email, password)
        )
        conn.commit()
        success = True
    except psycopg2.IntegrityError:
        # Ошибка уникальности email
        success = False
    finally:
        cur.close()
        conn.close()
    
    return success


@login_manager.user_loader
def load_user(user_id):
    return get_user_by_id(int(user_id))


# Инициализация базы данных при запуске
init_db()


# Маршрут для корневой страницы
@app.route('/')
def index():
    if current_user.is_authenticated:
        return render_template('index.html', user=current_user)
    else:
        return redirect(url_for('login'))


# Маршрут для страницы входа (GET и POST)
@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    
    if request.method == 'POST':
        # Получение данных из формы
        email = request.form.get('email')
        password = request.form.get('password')
        
        # Проверка обязательных полей
        if not email or not password:
            error = 'Все поля обязательны для заполнения'
            return render_template('login.html', error=error)
        
        # Поиск пользователя по email
        user = get_user_by_email(email)
        
        # Проверка существования пользователя
        if not user:
            error = 'Пользователь с таким email не найден'
            return render_template('login.html', error=error)
        
        # Проверка пароля
        if not check_password_hash(user.password, password):
            error = 'Неверный пароль'
            return render_template('login.html', error=error)
        
        # Успешная авторизация
        login_user(user)
        return redirect(url_for('index'))
    
    # GET запрос - отображение формы входа
    return render_template('login.html', error=error)


# Маршрут для страницы регистрации (GET и POST)
@app.route('/signup', methods=['GET', 'POST'])
def signup():
    error = None
    success = None
    
    if request.method == 'POST':
        # Получение данных из формы
        name = request.form.get('name')
        email = request.form.get('email')
        password = request.form.get('password')
        
        # Проверка обязательных полей
        if not name or not email or not password:
            error = 'Все поля обязательны для заполнения'
            return render_template('signup.html', error=error)
        
        # Проверка существования пользователя с таким email
        existing_user = get_user_by_email(email)
        if existing_user:
            error = 'Пользователь с таким email уже существует'
            return render_template('signup.html', error=error)
        
        # Создание нового пользователя с хешированным паролем
        hashed_password = generate_password_hash(password, method='pbkdf2:sha256')
        
        # Сохранение пользователя в базе данных
        if create_user(name, email, hashed_password):
            success = 'Регистрация успешна! Теперь вы можете войти.'
            return render_template('signup.html', success=success)
        else:
            error = 'Ошибка при регистрации пользователя'
            return render_template('signup.html', error=error)
    
    # GET запрос - отображение формы регистрации
    return render_template('signup.html', error=error, success=success)


# Маршрут для выхода из системы
@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


# Запуск приложения
if __name__ == '__main__':
    app.run(debug=True)