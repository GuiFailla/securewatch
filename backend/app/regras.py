import re
from collections import defaultdict
from datetime import timedelta
from urllib.parse import unquote

ORDEM_GRAVIDADE = {"critica": 0, "alta": 1, "media": 2, "baixa": 3}

PADROES_SQLI = [
    r"union\s+select",
    r"\bor\b\s+['\"]?1['\"]?\s*=\s*['\"]?1",
    r"drop\s+table",
    r"'\s*or\s*'",
]
PADROES_TRAVERSAL = [r"\.\./", r"/etc/passwd", r"/etc/shadow"]


# ---------- Funções auxiliares ----------

def agrupar_por_ip(registros):
    grupos = defaultdict(list)
    for r in registros:
        grupos[r["ip"]].append(r)
    return grupos


def tem_rajada(horarios, minutos, minimo):
    """True se existir uma janela de `minutos` com pelo menos `minimo` eventos."""
    horarios = sorted(horarios)
    inicio = 0
    for fim in range(len(horarios)):
        while horarios[fim] - horarios[inicio] > timedelta(minutes=minutos):
            inicio += 1
        if fim - inicio + 1 >= minimo:
            return True
    return False


def criar_alerta(tipo, gravidade, ip, descricao, eventos):
    horarios = [e["horario"] for e in eventos]
    return {
        "tipo": tipo,
        "gravidade": gravidade,
        "ip": ip,
        "descricao": descricao,
        "quantidade": len(eventos),
        "inicio": min(horarios),
        "fim": max(horarios),
    }


# ---------- Detectores ----------

def detectar_forca_bruta(registros):
    alertas = []
    for ip, regs in agrupar_por_ip(registros).items():
        falhas = [r for r in regs
                  if r["metodo"] == "POST" and r["caminho"] == "/login" and r["status"] == 401]
        if not tem_rajada([r["horario"] for r in falhas], minutos=5, minimo=10):
            continue
        primeira_falha = min(r["horario"] for r in falhas)
        entrou = any(r["caminho"] == "/login" and r["status"] == 200
                     and r["horario"] >= primeira_falha for r in regs)
        if entrou:
            gravidade = "critica"
            descricao = "Muitas falhas de login seguidas de um login bem-sucedido: possível invasão"
        else:
            gravidade = "alta"
            descricao = "Muitas falhas de login em poucos minutos: tentativa de força bruta"
        alertas.append(criar_alerta("forca_bruta", gravidade, ip, descricao, falhas))
    return alertas


def detectar_varredura(registros):
    alertas = []
    for ip, regs in agrupar_por_ip(registros).items():
        erros = [r for r in regs if r["status"] == 404]
        if tem_rajada([r["horario"] for r in erros], minutos=5, minimo=20):
            alertas.append(criar_alerta(
                "varredura", "media", ip,
                "Muitos erros 404 em poucos minutos: possível busca por rotas sensíveis",
                erros))
    return alertas


def detectar_por_padrao(registros, padroes, tipo, gravidade, descricao):
    regex = re.compile("|".join(padroes), re.IGNORECASE)
    alertas = []
    for ip, regs in agrupar_por_ip(registros).items():
        suspeitos = [r for r in regs if regex.search(unquote(r["caminho"]))]
        if suspeitos:
            alertas.append(criar_alerta(tipo, gravidade, ip, descricao, suspeitos))
    return alertas


def detectar_sql_injection(registros):
    return detectar_por_padrao(registros, PADROES_SQLI, "sql_injection", "alta",
                               "Comandos SQL encontrados na URL: tentativa de SQL injection")


def detectar_path_traversal(registros):
    return detectar_por_padrao(registros, PADROES_TRAVERSAL, "path_traversal", "alta",
                               "Tentativa de acessar arquivos do sistema usando ../")


# ---------- Função principal ----------

def analisar(registros):
    alertas = (detectar_forca_bruta(registros)
               + detectar_varredura(registros)
               + detectar_sql_injection(registros)
               + detectar_path_traversal(registros))
    return sorted(alertas, key=lambda a: ORDEM_GRAVIDADE[a["gravidade"]])