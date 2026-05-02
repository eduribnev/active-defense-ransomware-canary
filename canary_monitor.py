import time
import os
import hashlib
import subprocess
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# --- CONFIGURAÇÕES CRÍTICAS ---
# Certifique-se que o caminho abaixo é onde está o seu arquivo .txt
CAMINHO_MONITORAR = r'C:\Users\eduri\OneDrive\Documentos\Canary_Test'
ARQUIVO_ISCA = "_canary_backup_db.txt"
HASH_ORIGINAL = "2600E325BCDCA2DA692BE3D8D6758B048AAA8977B2B6F07C631CD72A624E820B"
INTERFACE_REDE = "Ethernet 2" 
LOG_ARQUIVO = "ataques_detectados.log"

def registrar_log(mensagem):
    """Registra eventos em um arquivo de log, criando-o se não existir."""
    timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
    try:
        # 'a+' abre para anexar e cria o arquivo se ele não existir
        with open(LOG_ARQUIVO, "a+", encoding="utf-8") as log:
            log.write(f"[{timestamp}] {mensagem}\n")
    except Exception as e:
        print(f"❌ Erro ao escrever no log: {e}")

def gerar_hash(caminho):
    """Calcula o SHA-256 do arquivo para verificar integridade."""
    hasher = hashlib.sha256()
    try:
        with open(caminho, 'rb') as f:
            hasher.update(f.read())
        return hasher.hexdigest()
    except Exception:
        return None

class MonitorAtaque(FileSystemEventHandler):
    def disparar_lockdown(self):
        """Executa o isolamento de rede e captura erros do sistema."""
        print(f"\n🔒 [LOCKDOWN] Tentando isolar a interface: {INTERFACE_REDE}...")
        registrar_log(f"PROTOCOLO DE LOCKDOWN ATIVADO para a interface {INTERFACE_REDE}")
        
        # Comando para desativar a rede
        comando = f'netsh interface set interface "{INTERFACE_REDE}" disable'
        
        # Executa capturando a saída de erro (stderr)
        resultado = subprocess.run(comando, shell=True, capture_output=True, text=True)
        
        if resultado.returncode != 0:
            print(f"❌ ERRO DO WINDOWS: {resultado.stderr.strip()}")
            registrar_log(f"FALHA NO LOCKDOWN: {resultado.stderr.strip()}")
        else:
            print("✅ Sucesso! Máquina isolada da rede.")
            registrar_log("LOCKDOWN EXECUTADO COM SUCESSO.")

    def on_modified(self, event):
        if ARQUIVO_ISCA in event.src_path:
            novo_hash = gerar_hash(event.src_path)
            if novo_hash and novo_hash != HASH_ORIGINAL:
                msg = f"ALERTA: Modificação detectada em {event.src_path}"
                print(f"\n🚨 {msg}")
                registrar_log(msg)
                self.disparar_lockdown()

    def on_deleted(self, event):
        if ARQUIVO_ISCA in event.src_path:
            msg = f"CRÍTICO: O arquivo Canary foi DELETADO!"
            print(f"\n🚨 {msg}")
            registrar_log(msg)
            self.disparar_lockdown()

# --- INICIALIZAÇÃO ---
if __name__ == "__main__":
    event_handler = MonitorAtaque()
    observer = Observer()
    observer.schedule(event_handler, CAMINHO_MONITORAR, recursive=False)
    
    print("-" * 50)
    print(f"🛡️  SISTEMA DE DEFESA ATIVA INICIADO")
    print(f"📂 Monitorando: {CAMINHO_MONITORAR}")
    print(f"🌐 Interface de Bloqueio: {INTERFACE_REDE}")
    print("-" * 50)
    
    registrar_log("Monitoramento iniciado.")
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nDesligando monitoramento...")
        observer.stop()
    observer.join()