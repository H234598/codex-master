# Stillgelegter Enforced-Pilot-Provisioner

Der Pilot-Provisioner verwaltete eine frühere Schema-1-Konfiguration und ein
lokales Pilotjournal. Die geschützte Runtime setzt Schema 3 und einen gültigen
Vault-Checkpoint voraus. Der Wrapper und seine Implementierung wurden deshalb
aus dem aktiven Quellbaum entfernt.

Der historische Quellstand enthält die damalige Implementierung, ihre Tests
und die Betreiberhinweise. [Historischer Quellstand](https://github.com/H234598/codex-master/tree/2c720281392a78aa657ad10326196f9dc7004704)

Die Entfernung enthält keine Migration, die vorhandene Pilotjournale oder
Principal-Daten ändert. Für die laufende geschützte Generation gilt der
aktuelle Betriebsweg. [Hive-Betrieb](hive-operations.md)
