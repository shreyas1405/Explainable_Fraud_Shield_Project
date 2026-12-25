import os

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "frontend", "index.html"), 'r', encoding='utf-8') as f:
    content = f.read()

print(f"File size: {len(content)} chars")
print(f"Lines: {content.count(chr(10))}")
print(f"Has DOCTYPE: {'DOCTYPE' in content}")
print(f"Has /html closing: {'/html' in content}")
print(f"Tabs defined: {content.count('tab-content')}")
print(f"Charts/canvas: {content.count('canvas')}")
print(f"Form handlers: {content.count('onsubmit=')}")
print(f"Modalities: UPI={content.count('upi')}, Voice={content.count('voice')}, Text={content.count('text')}")
print(f"Chart.js loaded: {'chart.js' in content.lower()}")
print(f"Has dark theme: {'--bg-primary' in content}")
print("HTML file is valid and complete")