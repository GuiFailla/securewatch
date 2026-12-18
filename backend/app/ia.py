import json
import os

from anthropic import Anthropic
from dotenv import load_dotenv

load_dotenv()

MODELO = os.getenv("ANTHROPIC_MODEL", "claude-haiku-5-5")

SISTEMA = (
    "Você é um analista de segurança (SOC) explicando alertas para um desenvolvedor iniciante. "
    "Responda SEMPRE em português do Brasil e SOMENTE com um JSON válido, sem texto antes "
    "ou depois, no formato: "
    '{"explicacao": "...", "impacto": "...", "recomendacoes": ["...", "..."]}. '
    "A explicação deve ter no máximo 3 frases, em linguagem simples. "
    "Dê de 3 a 4 recomendações práticas e curtas."
)

EXPLICACOES_PADRAO = {
    "forca_bruta": {
        "explicacao": "Um mesmo IP tentou fazer login muitas vezes em poucos minutos, errando a senha. Isso é típico de um programa testando senhas automaticamente.",
        "impacto": "Se alguma tentativa deu certo, o atacante pode ter acessado uma conta. Mesmo sem sucesso, o volume de tentativas sobrecarrega o sistema.",
        "recomendacoes": [
            "Limitar as tentativas de login por IP (rate limiting)",
            "Exigir senhas fortes e autenticação em dois fatores",
            "Se houve um login bem-sucedido após as falhas, trocar a senha da conta e revisar o que foi acessado",
            "Considerar bloquear o IP no firewall",
        ],
    },
    "varredura": {
        "explicacao": "Um IP pediu muitas páginas que não existem em poucos minutos, como /admin, /.env e /backup.zip. Isso indica uma ferramenta automática procurando arquivos e painéis expostos.",
        "impacto": "Não é um ataque bem-sucedido por si só, mas é um reconhecimento: se algum desses arquivos existir, pode vazar senhas ou dados.",
        "recomendacoes": [
            "Confirmar que arquivos sensíveis (.env, backups, .git) não estão acessíveis publicamente",
            "Limitar requisições por IP",
            "Bloquear o IP se a atividade continuar",
            "Monitorar se o mesmo IP tenta outros tipos de ataque",
        ],
    },
    "sql_injection": {
        "explicacao": "Um IP enviou, na URL, trechos de comandos SQL (como UNION SELECT ou DROP TABLE). O objetivo é enganar a aplicação para executar comandos no banco de dados.",
        "impacto": "Se a aplicação for vulnerável, o atacante pode ler, alterar ou apagar dados, incluindo usuários e senhas. Respostas de erro (400/500) costumam indicar que o ataque falhou, mas vale revisar o código.",
        "recomendacoes": [
            "Usar consultas parametrizadas ou um ORM, nunca montar SQL concatenando texto do usuário",
            "Validar e limpar as entradas",
            "Usar um WAF ou regras no Nginx para barrar esses padrões",
            "Dar ao usuário do banco só as permissões necessárias",
        ],
    },
    "path_traversal": {
        "explicacao": "Um IP tentou usar sequências como ../ para sair da pasta do site e ler arquivos do servidor, como /etc/passwd.",
        "impacto": "Se a aplicação for vulnerável, o atacante pode ler arquivos sensíveis do sistema, como senhas e configurações. Respostas 400 ou 403 indicam que o servidor bloqueou.",
        "recomendacoes": [
            "Nunca usar caminhos recebidos do usuário diretamente para abrir arquivos",
            "Validar e normalizar os caminhos, permitindo só uma pasta específica",
            "Manter o servidor e o Nginx atualizados",
            "Bloquear o IP se as tentativas continuarem",
        ],
    },
}

EXPLICACAO_GENERICA = {
    "explicacao": "Foi detectada uma atividade suspeita vinda deste IP.",
    "impacto": "O impacto depende de como a aplicação responde a esse tipo de requisição.",
    "recomendacoes": [
        "Revisar os logs desse IP",
        "Considerar bloquear o IP se a atividade continuar",
    ],
}


class ErroIA(Exception):
    pass


def _explicacao_padrao(alerta) -> dict:
    base = EXPLICACOES_PADRAO.get(alerta.tipo, EXPLICACAO_GENERICA)
    return {**base, "fonte": "padrao"}


def _chamar_claude(alerta) -> dict:
    chave = os.getenv("ANTHROPIC_API_KEY")
    if not chave:
        raise ErroIA("ANTHROPIC_API_KEY não configurada no arquivo .env")

    # Enviamos só os campos estruturados do alerta, nunca as linhas cruas do log
    dados = {
        "tipo": alerta.tipo,
        "gravidade": alerta.gravidade,
        "ip": alerta.ip,
        "descricao": alerta.descricao,
        "quantidade_de_eventos": alerta.quantidade,
        "inicio": alerta.inicio.isoformat(),
        "fim": alerta.fim.isoformat(),
    }

    try:
        cliente = Anthropic(api_key=chave)
        resposta = cliente.messages.create(
            model=MODELO,
            max_tokens=800,
            system=SISTEMA,
            messages=[{
                "role": "user",
                "content": "Analise este alerta detectado em logs do Nginx:\n"
                           + json.dumps(dados, ensure_ascii=False),
            }],
        )
        texto = resposta.content[0].text.strip()
        texto = texto.replace("```json", "").replace("```", "").strip()
        resultado = json.loads(texto)
        resultado["fonte"] = "ia"
        return resultado
    except json.JSONDecodeError:
        raise ErroIA("A IA devolveu uma resposta em formato inválido.")
    except Exception as e:
        raise ErroIA(f"Erro na chamada à IA: {e}")


def explicar_alerta(alerta) -> dict:
    """Tenta usar a IA; se não der (sem chave, sem crédito, fora do ar), usa a explicação padrão."""
    try:
        return _chamar_claude(alerta)
    except ErroIA as e:
        print(f"IA indisponível, usando explicação padrão: {e}")
        return _explicacao_padrao(alerta)