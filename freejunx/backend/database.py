import sqlite3
import json
from datetime import datetime

class Database:
    def __init__(self, db_name='freejunx.db'):
        self.db_name = db_name
        self.init_database()
    
    def get_connection(self):
        return sqlite3.connect(self.db_name)
    
    def init_database(self):
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Products table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                price REAL NOT NULL,
                description TEXT,
                image TEXT,
                available INTEGER DEFAULT 1
            )
        ''')
        
        # Orders table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_name TEXT NOT NULL,
                customer_phone TEXT NOT NULL,
                customer_address TEXT NOT NULL,
                items TEXT NOT NULL,
                total REAL NOT NULL,
                status TEXT DEFAULT 'pending',
                assigned_rider TEXT,
                payment_method TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Users table (admin and riders)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL,
                name TEXT NOT NULL
            )
        ''')
        
        conn.commit()
        
        # Insert default admin and sample data if tables are empty
        cursor.execute('SELECT COUNT(*) FROM users')
        if cursor.fetchone()[0] == 0:
            cursor.execute('''
                INSERT INTO users (username, password, role, name) VALUES
                ('admin', 'admin123', 'admin', 'Administrator'),
                ('rider1', 'rider123', 'rider', 'John Rider'),
                ('rider2', 'rider123', 'rider', 'Sarah Rider')
            ''')
        
        cursor.execute('SELECT COUNT(*) FROM products')
        if cursor.fetchone()[0] == 0:
            sample_products = [
                # Burgers
                ('Classic Beef Burger', 'burger', 8.99, 'Juicy beef patty with fresh lettuce, tomato, and special sauce', 'burger1.jpg'),
                ('Chicken Burger', 'burger', 7.99, 'Grilled chicken breast with mayo and crispy lettuce', 'burger2.jpg'),
                ('Veggie Burger', 'burger', 6.99, 'Plant-based patty with avocado and fresh vegetables', 'burger3.jpg'),
                ('Double Cheese Burger', 'burger', 10.99, 'Two beef patties with double cheese and bacon', 'burger4.jpg'),
                
                # Salads
                ('Caesar Salad', 'salad', 6.99, 'Fresh romaine lettuce with caesar dressing and croutons', 'salad1.jpg'),
                ('Greek Salad', 'salad', 7.99, 'Tomatoes, cucumber, olives, feta cheese with olive oil', 'salad2.jpg'),
                ('Garden Fresh Salad', 'salad', 5.99, 'Mixed greens with seasonal vegetables', 'salad3.jpg'),
                ('Chicken Caesar Salad', 'salad', 8.99, 'Caesar salad topped with grilled chicken strips', 'salad4.jpg'),
                
                # Rice Bowls
                ('Teriyaki Chicken Bowl', 'rice', 9.99, 'Grilled chicken with teriyaki sauce over steamed rice', 'rice1.jpg'),
                ('Beef Bulgogi Bowl', 'rice', 10.99, 'Korean-style marinated beef with vegetables and rice', 'rice2.jpg'),
                ('Vegetable Fried Rice', 'rice', 7.99, 'Stir-fried rice with mixed vegetables and soy sauce', 'rice3.jpg'),
                ('Spicy Tofu Rice Bowl', 'rice', 8.99, 'Crispy tofu with spicy sauce and steamed rice', 'rice4.jpg'),
                
                # Beverages
                ('Fresh Orange Juice', 'beverage', 3.99, 'Freshly squeezed orange juice', 'drink1.jpg'),
                ('Green Smoothie', 'beverage', 4.99, 'Healthy blend of spinach, banana, and apple', 'drink2.jpg'),
                ('Iced Coffee', 'beverage', 3.49, 'Cold brew coffee with ice', 'drink3.jpg'),
                ('Lemonade', 'beverage', 2.99, 'Fresh homemade lemonade', 'drink4.jpg'),
                ('Mango Lassi', 'beverage', 4.49, 'Traditional Indian mango yogurt drink', 'drink5.jpg'),
                ('Mineral Water', 'beverage', 1.99, 'Bottled mineral water', 'drink6.jpg')
            ]
            
            cursor.executemany('''
                INSERT INTO products (name, category, price, description, image)
                VALUES (?, ?, ?, ?, ?)
            ''', sample_products)
        
        conn.commit()
        conn.close()
    
    def get_all_products(self, category=None):
        conn = self.get_connection()
        cursor = conn.cursor()
        
        if category:
            cursor.execute('SELECT * FROM products WHERE category = ? AND available = 1', (category,))
        else:
            cursor.execute('SELECT * FROM products WHERE available = 1')
        
        products = cursor.fetchall()
        conn.close()
        return products
    
    def get_product_by_id(self, product_id):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM products WHERE id = ?', (product_id,))
        product = cursor.fetchone()
        conn.close()
        return product
    
    def add_product(self, name, category, price, description, image):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO products (name, category, price, description, image)
            VALUES (?, ?, ?, ?, ?)
        ''', (name, category, price, description, image))
        conn.commit()
        product_id = cursor.lastrowid
        conn.close()
        return product_id
    
    def update_product(self, product_id, name, category, price, description, image):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE products
            SET name = ?, category = ?, price = ?, description = ?, image = ?
            WHERE id = ?
        ''', (name, category, price, description, image, product_id))
        conn.commit()
        conn.close()
    
    def delete_product(self, product_id):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('UPDATE products SET available = 0 WHERE id = ?', (product_id,))
        conn.commit()
        conn.close()
    
    def create_order(self, customer_name, customer_phone, customer_address, items, total, payment_method):
        conn = self.get_connection()
        cursor = conn.cursor()
        items_json = json.dumps(items)
        cursor.execute('''
            INSERT INTO orders (customer_name, customer_phone, customer_address, items, total, payment_method)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (customer_name, customer_phone, customer_address, items_json, total, payment_method))
        conn.commit()
        order_id = cursor.lastrowid
        conn.close()
        return order_id
    
    def get_all_orders(self, status=None):
        conn = self.get_connection()
        cursor = conn.cursor()
        
        if status:
            cursor.execute('SELECT * FROM orders WHERE status = ? ORDER BY created_at DESC', (status,))
        else:
            cursor.execute('SELECT * FROM orders ORDER BY created_at DESC')
        
        orders = cursor.fetchall()
        conn.close()
        return orders
    
    def get_order_by_id(self, order_id):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM orders WHERE id = ?', (order_id,))
        order = cursor.fetchone()
        conn.close()
        return order
    
    def update_order_status(self, order_id, status):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE orders
            SET status = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (status, order_id))
        conn.commit()
        conn.close()
    
    def assign_order_to_rider(self, order_id, rider_name):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE orders
            SET assigned_rider = ?, status = 'assigned', updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (rider_name, order_id))
        conn.commit()
        conn.close()
    
    def get_rider_orders(self, rider_name):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM orders 
            WHERE assigned_rider = ? AND status != 'delivered'
            ORDER BY created_at DESC
        ''', (rider_name,))
        orders = cursor.fetchall()
        conn.close()
        return orders
    
    def verify_user(self, username, password):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ? AND password = ?', (username, password))
        user = cursor.fetchone()
        conn.close()
        return user
    
    def get_daily_summary(self, date=None):
        conn = self.get_connection()
        cursor = conn.cursor()
        
        if date is None:
            date = datetime.now().strftime('%Y-%m-%d')
        
        cursor.execute('''
            SELECT * FROM orders 
            WHERE DATE(created_at) = ?
            ORDER BY created_at DESC
        ''', (date,))
        
        orders = cursor.fetchall()
        conn.close()
        return orders

if __name__ == '__main__':
    db = Database()
    print("Database initialized successfully!")
    print(f"Total products: {len(db.get_all_products())}")
    print(f"Total orders: {len(db.get_all_orders())}")
