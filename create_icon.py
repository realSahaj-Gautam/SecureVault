from PIL import Image, ImageDraw, ImageFont
import os

# Create 256x256 image with dark background
img = Image.new('RGBA', (256, 256), (13, 13, 20, 255))
draw = ImageDraw.Draw(img)

# Draw dark card background circle
draw.ellipse([20, 20, 236, 236], fill=(26, 26, 46, 255), outline=(108, 99, 255, 255), width=6)

# Draw lock body
draw.rounded_rectangle([88, 120, 168, 196], radius=10, fill=(108, 99, 255, 255))

# Draw lock shackle (arc)
draw.arc([96, 72, 160, 140], start=180, end=0, fill=(108, 99, 255, 255), width=14)

# Draw keyhole
draw.ellipse([118, 142, 138, 162], fill=(13, 13, 20, 255))
draw.rectangle([124, 155, 132, 175], fill=(13, 13, 20, 255))

# Save as ICO
img.save("SecureVault.ico", format="ICO", sizes=[(256,256), (128,128), (64,64), (32,32), (16,16)])
print("Icon created: SecureVault.ico")
EOF
