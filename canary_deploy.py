import os
import hashlib

# Lista de diretórios para monitorar (Ajuste para os seus caminhos)
DIRETORIOS_ALVO = [
    r'C:\Users\eduri\OneDrive\Documentos\Canary_Test',
]

def gerar_hash(caminho_arquivo):
    """Gera o hash SHA-256 de um arquivo isca."""
    hasher = hashlib.sha256()
    with open(caminho_arquivo, 'rb') as f:
        buf = f.read()
        hasher.update(buf)
    return hasher.hexdigest()

def criar_iscas():
    """Cria arquivos isca e retorna um dicionário com seus hashes iniciais."""
    iscas_config = {}
    for pasta in DIRETORIOS_ALVO:
        if not os.path.exists(pasta):
            os.makedirs(pasta)
            
        caminho_isca = os.path.join(pasta, "_canary_backup_db.txt")
        
        # Cria o arquivo com um conteúdo fixo
        with open(caminho_isca, 'w') as f:
            f.write("DADOS_CRITICOS_SISTEMA_NAO_ALTERAR")
            
        iscas_config[caminho_isca] = gerar_hash(caminho_isca)
        print(f"✅ Isca criada em: {caminho_isca}")
        
    return iscas_config

# Teste inicial
print("Iniciando implantação de Canaries...")
banco_de_hashes = criar_iscas()