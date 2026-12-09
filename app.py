import os
import sqlite3
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY", "change-this-secret-key-before-deployment"
)

csrf = CSRFProtect(app)

DB_NAME = os.path.join(os.path.dirname(__file__), "users.db")

STATUSES = [
    "Pending",
    "Confirmed",
    "Preparing",
    "Out for Delivery",
    "Delivered",
    "Cancelled"
]


# DATABASE CONNECTION
def get_db():
    db = sqlite3.connect(DB_NAME)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


# CREATE DATABASE AND TABLES
def init_db():
    with get_db() as db:

        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS restaurants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            image_url TEXT,
            is_active INTEGER DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS foods (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            restaurant_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            description TEXT,
            price REAL NOT NULL,
            image_url TEXT,
            is_available INTEGER DEFAULT 1,
            FOREIGN KEY(restaurant_id)
                REFERENCES restaurants(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS cart (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            food_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL,
            UNIQUE(user_id, food_id),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(food_id) REFERENCES foods(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            delivery_address TEXT NOT NULL,
            phone TEXT NOT NULL,
            total REAL NOT NULL,
            payment_method TEXT DEFAULT 'Cash on Delivery',
            status TEXT DEFAULT 'Pending',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            food_id INTEGER,
            food_name TEXT NOT NULL,
            price REAL NOT NULL,
            quantity INTEGER NOT NULL,
            FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE,
            FOREIGN KEY(food_id) REFERENCES foods(id) ON DELETE SET NULL
        );
        """)

        # Add role column if using an older users table
        columns = [
            row["name"]
            for row in db.execute("PRAGMA table_info(users)").fetchall()
        ]

        if "role" not in columns:
            db.execute(
                "ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'customer'"
            )

        # Add sample restaurant and food items only once
        count = db.execute(
            "SELECT COUNT(*) FROM restaurants"
        ).fetchone()[0]

        if count == 0:
            db.execute("""
                INSERT INTO restaurants(name, description, image_url)
                VALUES (?, ?, ?)
            """, (
                "Spice Kitchen",
                "Fresh Indian food and delicious meals",
                "https://images.unsplash.com/photo-1517248135467-4c7edcad34c4?w=800"
            ))

            rid = db.execute(
                "SELECT last_insert_rowid()"
            ).fetchone()[0]

            sample_foods = [
                (
                    rid, "Chicken Biryani",
                    "Delicious chicken biryani", 180,
                    "https://images.unsplash.com/photo-1563379091339-03246963d96c?w=600"
                ),
                (
                    rid, "Veg Biryani",
                    "Fresh vegetable biryani", 140,
                    "https://images.unsplash.com/photo-1589302168068-964664d93dc0?w=600"
                ),
                (
                    rid, "Pizza",
                    "Cheesy pizza", 220,
                    "https://images.unsplash.com/photo-1513104890138-7c749659a591?w=600"
                ),
                (
                    rid, "Burger",
                    "Fresh vegetable burger", 110,
                    "https://images.unsplash.com/photo-1568901346375-23c9450c58cd?w=600"
                )
            ]

            db.executemany("""
                INSERT INTO foods
                (restaurant_id, name, description, price, image_url)
                VALUES (?, ?, ?, ?, ?)
            """, sample_foods)


# LOGIN REQUIRED DECORATOR
def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "error")
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper


# ADMIN REQUIRED DECORATOR
def admin_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            abort(403)

        return func(*args, **kwargs)
    return wrapper


# HOME
@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


# REGISTER
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("All fields are required.", "error")

        elif password != confirm:
            flash("Passwords do not match.", "error")

        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")

        else:
            hashed_password = generate_password_hash(password)

            try:
                with get_db() as db:
                    db.execute("""
                        INSERT INTO users(username, email, password)
                        VALUES (?, ?, ?)
                    """, (username, email, hashed_password))

                flash("Registration successful! Please login.", "success")
                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                flash("Email already registered.", "error")

    return render_template("register.html")


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        with get_db() as db:
            user = db.execute(
                "SELECT * FROM users WHERE email = ?",
                (email,)
            ).fetchone()

            if user:
                stored_password = user["password"]

                try:
                    valid = check_password_hash(
                        stored_password, password
                    )
                except (ValueError, TypeError):
                    valid = False

                # Support upgrading old plaintext passwords
                # from the earlier beginner version.
                if not valid and stored_password == password:
                    valid = True
                    db.execute(
                        "UPDATE users SET password=? WHERE id=?",
                        (generate_password_hash(password), user["id"])
                    )

                if valid:
                    session.clear()
                    session["user_id"] = user["id"]
                    session["username"] = user["username"]
                    session["role"] = user["role"]

                    flash("Login successful!", "success")

                    if user["role"] == "admin":
                        return redirect(url_for("admin_dashboard"))

                    return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "error")

    return render_template("login.html")


# LOGOUT
@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect(url_for("login"))


# CUSTOMER DASHBOARD
@app.route("/dashboard")
@login_required
def dashboard():

    search = request.args.get("q", "").strip()

    with get_db() as db:

        restaurants = db.execute("""
            SELECT * FROM restaurants
            WHERE is_active=1 AND name LIKE ?
        """, (f"%{search}%",)).fetchall()

        foods = db.execute("""
            SELECT foods.*, restaurants.name AS restaurant_name
            FROM foods
            JOIN restaurants
            ON foods.restaurant_id = restaurants.id
            WHERE foods.is_available=1
            AND restaurants.is_active=1
            AND (
                foods.name LIKE ?
                OR foods.description LIKE ?
                OR restaurants.name LIKE ?
            )
        """, (
            f"%{search}%",
            f"%{search}%",
            f"%{search}%"
        )).fetchall()

    return render_template(
        "dashboard.html",
        restaurants=restaurants,
        foods=foods,
        search=search
    )


# ADD TO CART
@app.route("/cart/add/<int:food_id>", methods=["POST"])
@login_required
def add_to_cart(food_id):

    try:
        quantity = int(request.form.get("quantity", 1))
        if quantity < 1 or quantity > 20:
            raise ValueError
    except ValueError:
        flash("Invalid quantity.", "error")
        return redirect(url_for("dashboard"))

    with get_db() as db:

        food = db.execute("""
            SELECT foods.id FROM foods
            JOIN restaurants ON foods.restaurant_id=restaurants.id
            WHERE foods.id=? AND foods.is_available=1
            AND restaurants.is_active=1
        """, (food_id,)).fetchone()

        if not food:
            abort(404)

        db.execute("""
            INSERT INTO cart(user_id, food_id, quantity)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id, food_id)
            DO UPDATE SET quantity=MIN(quantity+excluded.quantity,20)
        """, (session["user_id"], food_id, quantity))

    flash("Food added to cart!", "success")
    return redirect(url_for("view_cart"))


# VIEW CART
@app.route("/cart")
@login_required
def view_cart():

    with get_db() as db:
        items = db.execute("""
            SELECT cart.food_id, cart.quantity,
                   foods.name, foods.price, foods.image_url,
                   (cart.quantity * foods.price) AS subtotal
            FROM cart
            JOIN foods ON cart.food_id=foods.id
            WHERE cart.user_id=?
        """, (session["user_id"],)).fetchall()

    total = sum(item["subtotal"] for item in items)

    return render_template(
        "cart.html",
        items=items,
        total=total
    )


# UPDATE CART QUANTITY
@app.route("/cart/update/<int:food_id>", methods=["POST"])
@login_required
def update_cart(food_id):

    try:
        quantity = int(request.form.get("quantity", 1))
        if quantity < 1 or quantity > 20:
            raise ValueError
    except ValueError:
        flash("Quantity must be between 1 and 20.", "error")
        return redirect(url_for("view_cart"))

    with get_db() as db:
        db.execute("""
            UPDATE cart SET quantity=?
            WHERE user_id=? AND food_id=?
        """, (quantity, session["user_id"], food_id))

    return redirect(url_for("view_cart"))


# REMOVE CART ITEM
@app.route("/cart/remove/<int:food_id>", methods=["POST"])
@login_required
def remove_from_cart(food_id):

    with get_db() as db:
        db.execute("""
            DELETE FROM cart
            WHERE user_id=? AND food_id=?
        """, (session["user_id"], food_id))

    flash("Item removed from cart.", "success")
    return redirect(url_for("view_cart"))


# CHECKOUT
@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():

    with get_db() as db:
        items = db.execute("""
            SELECT cart.food_id, cart.quantity,
                   foods.name, foods.price,
                   foods.is_available, restaurants.is_active
            FROM cart
            JOIN foods ON cart.food_id=foods.id
            JOIN restaurants ON foods.restaurant_id=restaurants.id
            WHERE cart.user_id=?
        """, (session["user_id"],)).fetchall()

    if not items:
        flash("Your cart is empty.", "error")
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        address = request.form.get("address", "").strip()
        phone = request.form.get("phone", "").strip()

        if len(address) < 8:
            flash("Enter a valid delivery address.", "error")
            return redirect(url_for("checkout"))

        if not phone.isdigit() or not 10 <= len(phone) <= 15:
            flash("Enter a valid phone number.", "error")
            return redirect(url_for("checkout"))

        if any(not item["is_available"] or not item["is_active"]
               for item in items):
            flash("Some cart items are unavailable.", "error")
            return redirect(url_for("view_cart"))

        with get_db() as db:

            # Recalculate prices on the server
            rows = db.execute("""
                SELECT cart.food_id, cart.quantity,
                       foods.name, foods.price
                FROM cart
                JOIN foods ON cart.food_id=foods.id
                JOIN restaurants ON foods.restaurant_id=restaurants.id
                WHERE cart.user_id=?
                AND foods.is_available=1
                AND restaurants.is_active=1
            """, (session["user_id"],)).fetchall()

            if not rows:
                flash("No available items in cart.", "error")
                return redirect(url_for("view_cart"))

            total = sum(
                row["price"] * row["quantity"]
                for row in rows
            )

            cursor = db.execute("""
                INSERT INTO orders
                (user_id, delivery_address, phone, total)
                VALUES (?, ?, ?, ?)
            """, (
                session["user_id"],
                address,
                phone,
                total
            ))

            order_id = cursor.lastrowid

            db.executemany("""
                INSERT INTO order_items
                (order_id, food_id, food_name, price, quantity)
                VALUES (?, ?, ?, ?, ?)
            """, [
                (
                    order_id,
                    row["food_id"],
                    row["name"],
                    row["price"],
                    row["quantity"]
                )
                for row in rows
            ])

            db.execute(
                "DELETE FROM cart WHERE user_id=?",
                (session["user_id"],)
            )

        flash("Order placed successfully! Payment: COD.", "success")
        return redirect(url_for("orders"))

    total = sum(
        item["price"] * item["quantity"]
        for item in items
    )

    return render_template("checkout.html", total=total)


# CUSTOMER ORDER HISTORY
@app.route("/orders")
@login_required
def orders():

    with get_db() as db:

        order_list = db.execute("""
            SELECT * FROM orders
            WHERE user_id=?
            ORDER BY id DESC
        """, (session["user_id"],)).fetchall()

        details = {}

        for order in order_list:
            details[order["id"]] = db.execute("""
                SELECT * FROM order_items
                WHERE order_id=?
            """, (order["id"],)).fetchall()

    return render_template(
        "orders.html",
        orders=order_list,
        details=details
    )


# ---------------- ADMIN MODULE ----------------

# ADMIN DASHBOARD
@app.route("/admin")
@admin_required
def admin_dashboard():

    with get_db() as db:

        restaurants = db.execute(
            "SELECT * FROM restaurants ORDER BY id DESC"
        ).fetchall()

        foods = db.execute("""
            SELECT foods.*, restaurants.name AS restaurant_name
            FROM foods
            JOIN restaurants ON foods.restaurant_id=restaurants.id
            ORDER BY foods.id DESC
        """).fetchall()

        orders_list = db.execute("""
            SELECT orders.*, users.username, users.email
            FROM orders
            JOIN users ON orders.user_id=users.id
            ORDER BY orders.id DESC
        """).fetchall()

    return render_template(
        "admin.html",
        restaurants=restaurants,
        foods=foods,
        orders=orders_list,
        statuses=STATUSES
    )


# ADD RESTAURANT
@app.route("/admin/restaurant/add", methods=["POST"])
@admin_required
def add_restaurant():

    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    image = request.form.get("image_url", "").strip()

    if not name:
        flash("Restaurant name is required.", "error")
    else:
        with get_db() as db:
            db.execute("""
                INSERT INTO restaurants(name, description, image_url)
                VALUES (?, ?, ?)
            """, (name, description, image))

        flash("Restaurant added.", "success")

    return redirect(url_for("admin_dashboard"))


# EDIT RESTAURANT
@app.route("/admin/restaurant/edit/<int:rid>", methods=["POST"])
@admin_required
def edit_restaurant(rid):

    with get_db() as db:
        db.execute("""
            UPDATE restaurants
            SET name=?, description=?, image_url=?, is_active=?
            WHERE id=?
        """, (
            request.form.get("name", "").strip(),
            request.form.get("description", "").strip(),
            request.form.get("image_url", "").strip(),
            1 if request.form.get("is_active") == "1" else 0,
            rid
        ))

    flash("Restaurant updated.", "success")
    return redirect(url_for("admin_dashboard"))


# DELETE RESTAURANT
@app.route("/admin/restaurant/delete/<int:rid>", methods=["POST"])
@admin_required
def delete_restaurant(rid):

    with get_db() as db:
        db.execute(
            "DELETE FROM restaurants WHERE id=?",
            (rid,)
        )

    flash("Restaurant deleted.", "success")
    return redirect(url_for("admin_dashboard"))


# ADD FOOD
@app.route("/admin/food/add", methods=["POST"])
@admin_required
def add_food():

    try:
        restaurant_id = int(request.form.get("restaurant_id"))
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        price = float(request.form.get("price"))
        image = request.form.get("image_url", "").strip()

        if not name or price < 0:
            raise ValueError

        with get_db() as db:
            db.execute("""
                INSERT INTO foods
                (restaurant_id, name, description, price, image_url)
                VALUES (?, ?, ?, ?, ?)
            """, (restaurant_id, name, description, price, image))

        flash("Food item added.", "success")

    except (ValueError, TypeError, sqlite3.IntegrityError):
        flash("Please enter valid food details.", "error")

    return redirect(url_for("admin_dashboard"))


# EDIT FOOD
@app.route("/admin/food/edit/<int:fid>", methods=["POST"])
@admin_required
def edit_food(fid):

    try:
        price = float(request.form.get("price"))

        if price < 0:
            raise ValueError

        with get_db() as db:
            db.execute("""
                UPDATE foods
                SET name=?, description=?, price=?,
                    image_url=?, is_available=?
                WHERE id=?
            """, (
                request.form.get("name", "").strip(),
                request.form.get("description", "").strip(),
                price,
                request.form.get("image_url", "").strip(),
                1 if request.form.get("is_available") == "1" else 0,
                fid
            ))

        flash("Food item updated.", "success")

    except ValueError:
        flash("Enter a valid price.", "error")

    return redirect(url_for("admin_dashboard"))


# DELETE FOOD
@app.route("/admin/food/delete/<int:fid>", methods=["POST"])
@admin_required
def delete_food(fid):

    with get_db() as db:
        db.execute(
            "DELETE FROM foods WHERE id=?",
            (fid,)
        )

    flash("Food item deleted.", "success")
    return redirect(url_for("admin_dashboard"))


# UPDATE ORDER STATUS
@app.route("/admin/order/status/<int:oid>", methods=["POST"])
@admin_required
def update_order_status(oid):

    status = request.form.get("status")

    if status not in STATUSES:
        abort(400)

    with get_db() as db:
        db.execute("""
            UPDATE orders SET status=?
            WHERE id=?
        """, (status, oid))

    flash("Order status updated.", "success")
    return redirect(url_for("admin_dashboard"))


# ERROR PAGE
@app.errorhandler(403)
def forbidden(error):
    return render_template(
        "error.html",
        code=403,
        message="You are not allowed to access this page."
    ), 403


# RUN APPLICATION
if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5001)
           
         
    