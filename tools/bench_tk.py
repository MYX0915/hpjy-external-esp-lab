import tkinter as tk
import time

root = tk.Tk()
root.overrideredirect(True)
root.geometry("1024x768+890+41")
root.attributes("-topmost", True)
root.attributes("-transparentcolor", "#010203")
c = tk.Canvas(root, bg="#010203", highlightthickness=0, bd=0)
c.pack(fill="both", expand=True)
root.update_idletasks()

N = 579
ids = [c.create_line(0, 0, 0, 0, fill="#ff3030", width=2, tags="dyn") for _ in range(N)]
root.update_idletasks()

for it in ids:
    c.coords(it, 10, 10, 50, 50)
root.update_idletasks()

t0 = time.time()
for k in range(20):
    for i, it in enumerate(ids):
        c.coords(it, 20 + (i % 300), 20 + (i % 200), 40 + (i % 300), 60 + (i % 200))
t1 = time.time()
for k in range(20):
    for it in ids:
        c.itemconfigure(it, state="normal", fill="#ff3030")
t2 = time.time()
for k in range(20):
    c.itemconfigure("dyn", state="hidden")
    c.itemconfigure("dyn", state="normal")
t3 = time.time()
for k in range(20):
    c.update_idletasks()
t4 = time.time()
print("coords      %.2f ms/frame" % ((t1 - t0) / 20 * 1000))
print("itemconfig  %.2f ms/frame" % ((t2 - t1) / 20 * 1000))
print("tag-state   %.2f ms/frame" % ((t3 - t2) / 20 * 1000))
print("update_idl  %.2f ms/frame" % ((t4 - t3) / 20 * 1000))
root.destroy()
