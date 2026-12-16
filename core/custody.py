import hashlib
import json
from datetime import datetime, timezone


def seal_evidence(target: str, data: dict) -> dict:
    """
    Encapsula os dados coletados com metadados de rastreabilidade
    e gera um hash criptográfico SHA-256 para comprovar integridade.
    """
    # Uso obrigatório de UTC (Tempo Universal Coordenado) para evitar ambiguidades
    # de fuso horário em linhas do tempo investigativas e relatórios periciais
    collected_at = datetime.now(timezone.utc).isoformat()

    # sort_keys=True garante que a ordem das chaves no JSON seja sempre idêntica,
    # assegurando que o hash SHA-256 seja determinístico e verificável depois
    raw_payload = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    evidence_hash = hashlib.sha256(raw_payload).hexdigest()

    return {
        "metadata": {
            "tool": "SpecterRecon v1.0",
            "target": target,
            "timestamp_utc": collected_at,
            "sha256_integrity": evidence_hash,
        },
        "intelligence": data,
    }
