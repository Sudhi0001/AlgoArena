import json
from datetime import datetime
from database import Database

def export_daily_summary(date=None):
    """Export daily summary to a text file"""
    db = Database()
    
    if date is None:
        date = datetime.now().strftime('%Y-%m-%d')
    
    orders = db.get_daily_summary(date)
    
    # Calculate statistics
    total_orders = len(orders)
    total_revenue = sum(order[5] for order in orders)  # order[5] is total
    
    status_counts = {
        'pending': 0,
        'assigned': 0,
        'delivered': 0
    }
    
    # Create summary text
    summary_lines = []
    summary_lines.append("=" * 60)
    summary_lines.append(f"FREEJUNX DAILY SUMMARY - {date}")
    summary_lines.append("=" * 60)
    summary_lines.append("")
    summary_lines.append(f"Total Orders: {total_orders}")
    summary_lines.append(f"Total Revenue: ${total_revenue:.2f}")
    summary_lines.append("")
    summary_lines.append("-" * 60)
    summary_lines.append("ORDER DETAILS")
    summary_lines.append("-" * 60)
    summary_lines.append("")
    
    for order in orders:
        order_id = order[0]
        customer_name = order[1]
        customer_phone = order[2]
        customer_address = order[3]
        items = json.loads(order[4])
        total = order[5]
        status = order[6]
        assigned_rider = order[7] if order[7] else "Not Assigned"
        payment_method = order[8]
        created_at = order[9]
        
        status_counts[status] = status_counts.get(status, 0) + 1
        
        summary_lines.append(f"Order ID: #{order_id}")
        summary_lines.append(f"Customer: {customer_name}")
        summary_lines.append(f"Phone: {customer_phone}")
        summary_lines.append(f"Address: {customer_address}")
        summary_lines.append(f"Payment Method: {payment_method}")
        summary_lines.append(f"Status: {status.upper()}")
        summary_lines.append(f"Assigned Rider: {assigned_rider}")
        summary_lines.append(f"Order Time: {created_at}")
        summary_lines.append(f"Total Amount: ${total:.2f}")
        summary_lines.append("")
        summary_lines.append("Items:")
        
        for item in items:
            summary_lines.append(f"  - {item['name']} x{item['quantity']} @ ${item['price']:.2f} = ${item['quantity'] * item['price']:.2f}")
        
        summary_lines.append("")
        summary_lines.append("-" * 60)
        summary_lines.append("")
    
    summary_lines.append("")
    summary_lines.append("=" * 60)
    summary_lines.append("SUMMARY BY STATUS")
    summary_lines.append("=" * 60)
    for status, count in status_counts.items():
        summary_lines.append(f"{status.upper()}: {count} orders")
    
    summary_lines.append("")
    summary_lines.append("=" * 60)
    summary_lines.append(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    summary_lines.append("=" * 60)
    
    # Write to file
    filename = f"freejunx_summary_{date}.txt"
    with open(filename, 'w') as f:
        f.write('\n'.join(summary_lines))
    
    return filename, total_orders, total_revenue

if __name__ == '__main__':
    filename, orders, revenue = export_daily_summary()
    print(f"Summary exported to: {filename}")
    print(f"Total Orders: {orders}")
    print(f"Total Revenue: ${revenue:.2f}")
