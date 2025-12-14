line_len = 12


full = []
line = "b\""
for i in range(1, 0x100):
    line += f"\\x{i:02x}"
    if i % line_len == 0:
        line += "\"\n"
        full.append(line)
        line = "b\""



print("".join(full))
