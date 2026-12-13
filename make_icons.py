from pathlib import Path
from PIL import Image, ImageDraw

out_dir = Path("static")
out_dir.mkdir(exist_ok=True)

for size in (192, 512):
    img = Image.new("RGBA", (size, size), "#0f172a")
    draw = ImageDraw.Draw(img)
    pad = size // 6
    draw.rounded_rectangle(
        [pad, pad, size - pad, size - pad],
        radius=size // 8,
        fill="#38bdf8",
    )
    img.save(out_dir / f"icon-{size}.png", format="PNG")