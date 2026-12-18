from collections import Counter
from app.parser import ler_log

registros = ler_log("data/access.log")

print(f"Total de registros: {len(registros)}")
print("Primeiro registro:")
print(registros[0])

print("\nTop 5 IPs que mais fizeram requisições:")
contagem = Counter(r["ip"] for r in registros)
for ip, quantidade in contagem.most_common(5):
    print(f"  {ip}: {quantidade}")