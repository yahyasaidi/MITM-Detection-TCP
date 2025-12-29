import socket
import hashlib
import hmac
import time
import threading
import secrets


class SecureServer:
    def __init__(self, host='127.0.0.1', port=5555):
        self.host = host
        self.port = port
        self.server_socket = None
        self.shared_secret = b'SECRET_KEY_2025'  # Clé partagée (normalement échangée via Diffie-Hellman)
        self.sequence_numbers = {}  # Stocke les numéros de séquence par client
        self.message_history = {}  # Historique des messages pour détecter les replays

    def generate_hmac(self, message, seq_num):
        """Génère un HMAC pour garantir l'intégrité du message"""
        data = f"{message}:{seq_num}".encode()
        return hmac.new(self.shared_secret, data, hashlib.sha256).hexdigest()

    def verify_hmac(self, message, seq_num, received_hmac):
        """Vérifie le HMAC reçu"""
        expected_hmac = self.generate_hmac(message, seq_num)
        return hmac.compare_digest(expected_hmac, received_hmac)

    def detect_replay_attack(self, client_addr, message_hash, timestamp):
        """Détecte les attaques par rejeu (replay)"""
        client_key = str(client_addr)

        if client_key not in self.message_history:
            self.message_history[client_key] = []

        # Vérifie si le message a déjà été reçu récemment (dans les 60 dernières secondes)
        current_time = time.time()
        for old_hash, old_time in self.message_history[client_key]:
            if old_hash == message_hash and (current_time - old_time) < 60:
                return True  # Replay détecté !

        # Ajoute le message à l'historique
        self.message_history[client_key].append((message_hash, timestamp))

        # Nettoie les anciens messages (garde seulement les 100 derniers)
        if len(self.message_history[client_key]) > 100:
            self.message_history[client_key] = self.message_history[client_key][-100:]

        return False

    def detect_sequence_anomaly(self, client_addr, seq_num):
        """Détecte les anomalies dans les numéros de séquence"""
        client_key = str(client_addr)

        if client_key not in self.sequence_numbers:
            self.sequence_numbers[client_key] = seq_num
            return False

        expected_seq = self.sequence_numbers[client_key] + 1

        # Si le numéro de séquence n'est pas celui attendu
        if seq_num != expected_seq:
            # Tolérance pour les messages qui arrivent dans le désordre (±3)
            if abs(seq_num - expected_seq) > 3:
                return True  # Anomalie détectée !

        self.sequence_numbers[client_key] = max(seq_num, self.sequence_numbers[client_key])
        return False

    def handle_client(self, client_socket, client_addr):
        """Gère la communication avec un client"""
        print(f"\n[+] Nouvelle connexion de {client_addr}")

        try:
            while True:
                # Reçoit les données du client
                data = client_socket.recv(4096).decode('utf-8')
                if not data:
                    break

                print(f"\n[RECEPTION] Données brutes de {client_addr}: {data}")

                # Parse le message (format: SEQ_NUM|MESSAGE|HMAC|TIMESTAMP)
                try:
                    parts = data.split('|')
                    if len(parts) != 4:
                        print(f"[ALERTE] Format de message invalide de {client_addr}")
                        client_socket.send(b"ERREUR: Format invalide\n")
                        continue

                    seq_num = int(parts[0])
                    message = parts[1]
                    received_hmac = parts[2]
                    timestamp = float(parts[3])

                    # DÉTECTION 1: Vérification de l'intégrité (HMAC)
                    if not self.verify_hmac(message, seq_num, received_hmac):
                        print(f"[ALERTE MITM] ⚠️ MESSAGE MODIFIÉ détecté de {client_addr}!")
                        print(f"  → Le HMAC ne correspond pas. Message possiblement altéré.")
                        client_socket.send(b"ALERTE: Message modifie detecte!\n")
                        continue

                    # DÉTECTION 2: Vérification du numéro de séquence
                    if self.detect_sequence_anomaly(client_addr, seq_num):
                        print(f"[ALERTE MITM] ⚠️ ANOMALIE DE SÉQUENCE détectée de {client_addr}!")
                        print(f"  → Numéro de séquence inattendu: {seq_num}")
                        client_socket.send(b"ALERTE: Anomalie de sequence detectee!\n")
                        continue

                    # DÉTECTION 3: Vérification du replay
                    message_hash = hashlib.sha256(data.encode()).hexdigest()
                    if self.detect_replay_attack(client_addr, message_hash, timestamp):
                        print(f"[ALERTE MITM] ⚠️ ATTAQUE PAR REJEU détectée de {client_addr}!")
                        print(f"  → Ce message a déjà été reçu récemment.")
                        client_socket.send(b"ALERTE: Attaque par rejeu detectee!\n")
                        continue

                    # DÉTECTION 4: Vérification du timestamp (messages trop anciens)
                    current_time = time.time()
                    if abs(current_time - timestamp) > 30:  # Message plus vieux que 30 secondes
                        print(f"[ALERTE MITM] ⚠️ MESSAGE OBSOLÈTE détecté de {client_addr}!")
                        print(f"  → Timestamp suspect: {timestamp} (age: {current_time - timestamp:.2f}s)")
                        client_socket.send(b"ALERTE: Message trop ancien!\n")
                        continue

                    # Message valide
                    print(f"[✓] Message VALIDE de {client_addr}: '{message}'")
                    print(f"    Séquence: {seq_num}, Timestamp: {timestamp}")

                    # Envoie une réponse avec HMAC
                    response = f"Message recu: {message}"
                    response_hmac = self.generate_hmac(response, seq_num)
                    response_data = f"{seq_num}|{response}|{response_hmac}|{time.time()}\n"
                    client_socket.send(response_data.encode())

                except ValueError as e:
                    print(f"[ERREUR] Erreur de parsing de {client_addr}: {e}")
                    client_socket.send(b"ERREUR: Donnees invalides\n")

        except Exception as e:
            print(f"[ERREUR] Erreur avec le client {client_addr}: {e}")
        finally:
            print(f"[-] Connexion fermée avec {client_addr}")
            client_socket.close()

    def start(self):
        """Démarre le serveur"""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)
            print(f"[*] Serveur de détection MITM démarré sur {self.host}:{self.port}")
            print(f"[*] En attente de connexions...")
            print(f"\n{'=' * 60}")
            print("MÉCANISMES DE DÉTECTION ACTIFS:")
            print("  1. Vérification HMAC (intégrité)")
            print("  2. Contrôle des numéros de séquence")
            print("  3. Détection des attaques par rejeu")
            print("  4. Validation des timestamps")
            print(f"{'=' * 60}\n")

            while True:
                client_socket, client_addr = self.server_socket.accept()
                # Crée un thread pour chaque client
                client_thread = threading.Thread(
                    target=self.handle_client,
                    args=(client_socket, client_addr)
                )
                client_thread.daemon = True
                client_thread.start()

        except KeyboardInterrupt:
            print("\n[*] Arrêt du serveur...")
        finally:
            if self.server_socket:
                self.server_socket.close()


if __name__ == "__main__":
    server = SecureServer()
    server.start()