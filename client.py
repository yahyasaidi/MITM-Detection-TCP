import socket
import hashlib
import hmac
import time


class SecureClient:
    def __init__(self, host='127.0.0.1', port=5555):
        self.host = host
        self.port = port
        self.client_socket = None
        self.shared_secret = b'SECRET_KEY_2025'  # Même clé que le serveur
        self.sequence_number = 0

    def generate_hmac(self, message, seq_num):
        """Génère un HMAC pour le message"""
        data = f"{message}:{seq_num}".encode()
        return hmac.new(self.shared_secret, data, hashlib.sha256).hexdigest()

    def send_message(self, message):
        """Envoie un message sécurisé au serveur"""
        self.sequence_number += 1
        timestamp = time.time()

        # Génère le HMAC
        message_hmac = self.generate_hmac(message, self.sequence_number)

        # Format: SEQ_NUM|MESSAGE|HMAC|TIMESTAMP
        data = f"{self.sequence_number}|{message}|{message_hmac}|{timestamp}"

        print(f"\n[ENVOI] Message #{self.sequence_number}: '{message}'")
        print(f"        HMAC: {message_hmac[:16]}...")
        print(f"        Timestamp: {timestamp}")

        # Envoie au serveur
        self.client_socket.send(data.encode())

        # Attend la réponse
        response = self.client_socket.recv(4096).decode('utf-8')
        print(f"[REPONSE] {response.strip()}")

        return response

    def connect(self):
        """Se connecte au serveur"""
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.client_socket.connect((self.host, self.port))
            print(f"[+] Connecté au serveur {self.host}:{self.port}")
            return True
        except Exception as e:
            print(f"[ERREUR] Impossible de se connecter: {e}")
            return False

    def disconnect(self):
        """Ferme la connexion"""
        if self.client_socket:
            self.client_socket.close()
            print("[*] Déconnecté du serveur")

    def interactive_mode(self):
        """Mode interactif pour envoyer des messages"""
        print("\n" + "=" * 60)
        print("CLIENT SÉCURISÉ - Mode Interactif")
        print("=" * 60)
        print("Commandes:")
        print("  - Tapez un message pour l'envoyer")
        print("  - 'quit' pour quitter")
        print("=" * 60 + "\n")

        while True:
            try:
                message = input("Message > ").strip()

                if message.lower() == 'quit':
                    break

                if not message:
                    continue

                self.send_message(message)

            except KeyboardInterrupt:
                print("\n[*] Interruption...")
                break
            except Exception as e:
                print(f"[ERREUR] {e}")
                break


if __name__ == "__main__":
    client = SecureClient()

    if client.connect():
        try:
            client.interactive_mode()
        finally:
            client.disconnect()