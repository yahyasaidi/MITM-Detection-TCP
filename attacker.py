import socket
import time


class MITMAttacker:
    """
    Simulateur d'attaque MITM pour tester les mécanismes de détection.
    À utiliser UNIQUEMENT dans un cadre pédagogique et local.
    """

    def __init__(self, server_host='127.0.0.1', server_port=5555):
        self.server_host = server_host
        self.server_port = server_port
        self.attacker_socket = None

    def connect(self):
        """Se connecte au serveur"""
        self.attacker_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.attacker_socket.connect((self.server_host, self.server_port))
            print(f"[+] Attaquant connecté au serveur {self.server_host}:{self.server_port}")
            return True
        except Exception as e:
            print(f"[ERREUR] Impossible de se connecter: {e}")
            return False

    def attack_modified_message(self):
        """
        ATTAQUE 1: Modification de message
        Envoie un message avec un contenu modifié mais garde le HMAC original
        → Le serveur détectera que le HMAC ne correspond pas
        """
        print("\n" + "=" * 60)
        print("ATTAQUE 1: Modification de Message")
        print("=" * 60)

        # Message falsifié avec un HMAC qui ne correspond pas
        seq_num = 1
        fake_message = "Message modifie par l'attaquant"
        fake_hmac = "abcd1234fakehmac5678efgh"  # HMAC invalide
        timestamp = time.time()

        data = f"{seq_num}|{fake_message}|{fake_hmac}|{timestamp}"

        print(f"[ATTAQUE] Envoi d'un message modifié...")
        print(f"          Message: '{fake_message}'")
        print(f"          HMAC: {fake_hmac} (invalide)")

        self.attacker_socket.send(data.encode())
        response = self.attacker_socket.recv(4096).decode('utf-8')

        print(f"[REPONSE SERVEUR] {response}")

        if "ALERTE" in response or "modifie" in response:
            print("[✓] Attaque DÉTECTÉE par le serveur!")
        else:
            print("[✗] Attaque NON détectée")

    def attack_replay(self, original_message):
        """
        ATTAQUE 2: Attaque par rejeu (Replay)
        Renvoie le même message plusieurs fois
        → Le serveur détectera le message dupliqué
        """
        print("\n" + "=" * 60)
        print("ATTAQUE 2: Attaque par Rejeu (Replay)")
        print("=" * 60)

        print(f"[ATTAQUE] Renvoi du même message 3 fois...")

        for i in range(3):
            print(f"\n  Tentative {i + 1}/3:")
            self.attacker_socket.send(original_message.encode())
            response = self.attacker_socket.recv(4096).decode('utf-8')
            print(f"  [REPONSE] {response.strip()}")
            time.sleep(0.5)

            if i > 0 and ("ALERTE" in response or "rejeu" in response):
                print(f"  [✓] Rejeu détecté à la tentative {i + 1}!")

    def attack_sequence_manipulation(self):
        """
        ATTAQUE 3: Manipulation des numéros de séquence
        Envoie des messages avec des numéros de séquence anormaux
        → Le serveur détectera l'anomalie
        """
        print("\n" + "=" * 60)
        print("ATTAQUE 3: Manipulation des Numéros de Séquence")
        print("=" * 60)

        # Envoie un message avec un numéro de séquence très élevé
        seq_num = 999
        message = "Message avec sequence anormale"
        fake_hmac = "fake_hmac_123"
        timestamp = time.time()

        data = f"{seq_num}|{message}|{fake_hmac}|{timestamp}"

        print(f"[ATTAQUE] Envoi d'un message avec séquence anormale...")
        print(f"          Numéro de séquence: {seq_num} (anormal)")

        self.attacker_socket.send(data.encode())
        response = self.attacker_socket.recv(4096).decode('utf-8')

        print(f"[REPONSE SERVEUR] {response}")

        if "ALERTE" in response or "sequence" in response:
            print("[✓] Anomalie DÉTECTÉE par le serveur!")
        else:
            print("[✗] Anomalie NON détectée")

    def attack_old_timestamp(self):
        """
        ATTAQUE 4: Message avec timestamp ancien
        Envoie un message avec un timestamp obsolète
        → Le serveur détectera que le message est trop ancien
        """
        print("\n" + "=" * 60)
        print("ATTAQUE 4: Message avec Timestamp Obsolète")
        print("=" * 60)

        seq_num = 1
        message = "Message avec timestamp ancien"
        fake_hmac = "fake_hmac_456"
        old_timestamp = time.time() - 60  # 60 secondes dans le passé

        data = f"{seq_num}|{message}|{fake_hmac}|{old_timestamp}"

        print(f"[ATTAQUE] Envoi d'un message avec timestamp obsolète...")
        print(f"          Timestamp: {old_timestamp} (60 secondes dans le passé)")

        self.attacker_socket.send(data.encode())
        response = self.attacker_socket.recv(4096).decode('utf-8')

        print(f"[REPONSE SERVEUR] {response}")

        if "ALERTE" in response or "ancien" in response:
            print("[✓] Message obsolète DÉTECTÉ par le serveur!")
        else:
            print("[✗] Message obsolète NON détecté")

    def run_all_attacks(self):
        """Lance toutes les attaques de test"""
        print("\n" + "=" * 60)
        print("SIMULATEUR D'ATTAQUES MITM")
        print("Cadre pédagogique - Tests locaux uniquement")
        print("=" * 60)

        # Attaque 1: Modification de message
        self.attack_modified_message()
        time.sleep(1)

        # Attaque 2: Rejeu
        # On crée d'abord un message "légitime" pour le rejouer
        original_msg = f"1|Message original|fake_hmac|{time.time()}"
        self.attack_replay(original_msg)
        time.sleep(1)

        # Attaque 3: Manipulation de séquence
        self.attack_sequence_manipulation()
        time.sleep(1)

        # Attaque 4: Timestamp ancien
        self.attack_old_timestamp()

        print("\n" + "=" * 60)
        print("FIN DES TESTS D'ATTAQUE")
        print("=" * 60)

    def disconnect(self):
        """Ferme la connexion"""
        if self.attacker_socket:
            self.attacker_socket.close()
            print("\n[*] Attaquant déconnecté")


def main():
    print("""
╔══════════════════════════════════════════════════════════════╗
║        SIMULATEUR D'ATTAQUE MITM - CADRE PÉDAGOGIQUE        ║
╚══════════════════════════════════════════════════════════════╝

Ce programme simule différentes attaques MITM pour tester
les mécanismes de détection du serveur sécurisé.

IMPORTANT: À utiliser UNIQUEMENT sur votre propre système
          dans un cadre éducatif.
    """)

    input("Appuyez sur Entrée pour lancer les tests d'attaque...")

    attacker = MITMAttacker()

    if attacker.connect():
        try:
            attacker.run_all_attacks()
        except KeyboardInterrupt:
            print("\n[*] Interruption...")
        except Exception as e:
            print(f"\n[ERREUR] {e}")
        finally:
            attacker.disconnect()
    else:
        print("[ERREUR] Impossible de se connecter au serveur")
        print("Assurez-vous que le serveur est lancé (server.py)")


if __name__ == "__main__":
    main()