import requests

# Mapeamento de endpoints públicos que retornam status HTTP previsíveis
# O placeholder '{}' será substituído dinamicamente pelo alvo investigado
PLATFORMS = {
    "GitHub": "[https://api.github.com/users/](https://api.github.com/users/){}",
    "Reddit": "[https://www.reddit.com/user/](https://www.reddit.com/user/){}/about.json",
    "GitLab": "[https://gitlab.com/api/v4/users?username=](https://gitlab.com/api/v4/users?username=){}",
}


def scan_username(username: str) -> list[dict]:
    """
    Consulta fontes abertas de forma passiva para verificar a presença
    de um identificador (username) em plataformas públicas.
    """
    findings = []

    # Definir um User-Agent explícito evita bloqueios automáticos aplicados
    # a requisições genéricas do Python (python-requests) e mantém transparência
    headers = {"User-Agent": "SpecterRecon-OSINT/1.0"}

    for name, url_template in PLATFORMS.items():
        url = url_template.format(username)
        try:
            # Timeout de 6s impede que uma plataforma lenta trave toda a investigação
            resp = requests.get(url, headers=headers, timeout=6)

            # Algumas APIs (como GitLab) retornam HTTP 200 com lista vazia '[]'
            # quando o usuário não existe; validamos o corpo para evitar falsos positivos
            if resp.status_code == 200 and resp.text.strip() not in ("[]", "{}"):
                findings.append({
                    "platform": name,
                    "url": url,
                    "http_status": resp.status_code,
                    "status": "FOUND",
                })
        except requests.RequestException:
            # Falhas de DNS, timeout ou recusa de conexão em um alvo isolado
            # são tratadas para garantir resiliência na varredura das demais fontes
            continue

    return findings
