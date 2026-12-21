# Equation Group (G0020): TTPs y detecciones para el SOC

Material técnico que acompaña al artículo de Leaders Radar "Equation Group: el grupo vinculado a la NSA que casi no aparece en los catálogos de amenazas".

**Autora:** Lorena González
**Versión de ATT&CK:** v20.1 (comprobada el 4 de diciembre de 2026)

## Cómo leer la tabla

- MITRE ATT&CK solo asigna cuatro técnicas a Equation Group. Van marcadas como **MITRE**.
- Las demás son **mapeo propio**, a partir de Kaspersky y de los avisos de CERT-EU, SANS e INCIBE.
- Las dos últimas filas describen herramientas filtradas por Shadow Brokers y usadas después por otros. No son actividad observada del grupo.
- Las detecciones son propias y están sin probar. Sirven como punto de partida para adaptar a cada red.
- Kaspersky no atribuye el grupo a ningún país. La prensa y varios analistas lo vinculan a la NSA. EE. UU. no lo ha reconocido.

## TTPs y detecciones

| Fase | Técnica (ATT&CK) | Origen | Qué se sabe | Qué detectar | Dónde mirar |
| --- | --- | --- | --- | --- | --- |
| Entrega | [T1195](https://attack.mitre.org/techniques/T1195/) Supply Chain Compromise | Mapeo propio | Infectó soportes físicos, como el CD de un congreso, antes de que llegaran a la víctima (Kaspersky) | Ejecución automática desde CD o USB y software instalado desde soportes que no coinciden con el original del fabricante | EDR y control de dispositivos |
| Selección de la víctima | [T1480.001](https://attack.mitre.org/techniques/T1480/001/) Environmental Keying | MITRE | Ató la entrega de la carga al entorno de la víctima | Procesos que recogen datos del equipo y descifran ficheros justo después | EDR |
| Ocultación | [T1564.005](https://attack.mitre.org/techniques/T1564/005/) Hidden File System | MITRE | Guardó un sistema de ficheros virtual cifrado dentro del registro | Valores binarios grandes y anómalos en el registro, sobre todo bajo claves del sistema | Sysmon 13 y EDR |
| Descubrimiento | [T1120](https://attack.mitre.org/techniques/T1120/) Peripheral Device Discovery | MITRE | Consultó datos del disco duro conectado para identificar su firmware | Consultas de modelo y versión de firmware del disco desde procesos que no son de inventario | EDR |
| Persistencia | [T1542.002](https://attack.mitre.org/techniques/T1542/002/) Component Firmware | MITRE | Sobrescribió el firmware de discos de algunos fabricantes | Versiones de firmware que no coinciden con las del fabricante y sectores ocultos en el disco | Inventario de hardware y herramientas del fabricante |
| Redes aisladas | [T1091](https://attack.mitre.org/techniques/T1091/) Replication Through Removable Media y [T1092](https://attack.mitre.org/techniques/T1092/) Communication Through Removable Media | Mapeo propio | Fanny se propagó por USB y usó zonas ocultas de la memoria para mover órdenes y datos (Kaspersky) | Dispositivos USB nuevos en equipos de redes aisladas y accesos directos que ejecutan código | Control de dispositivos (evento 6416) y EDR |
| Movimiento lateral | [T1210](https://attack.mitre.org/techniques/T1210/) Exploitation of Remote Services | Mapeo propio (MITRE la asigna a quienes usaron EternalBlue) | Herramienta filtrada en 2017. EternalBlue contra SMBv1, usada después por WannaCry y NotPetya | Tráfico SMBv1 en la red y conexiones al puerto 445 entre puestos de trabajo | IDS (firmas de EternalBlue) y NetFlow |
| Puerta trasera | Sin técnica asignada (DoublePulsar no tiene ficha en MITRE) | Mapeo propio | Herramienta de la misma filtración. WannaCry reutilizó los equipos que ya la tenían (CERT-EU) | Respuestas SMB anómalas típicas de DoublePulsar | IDS y escáneres de red |

## Estrategias de detección de MITRE

| Técnica | Estrategia |
| --- | --- |
| T1195 | DET0537 |
| T1480.001 | DET0474 |
| T1564.005 | DET0461 |
| T1120 | DET0491 |
| T1542.002 | DET0323 |
| T1091 | DET0301 |
| T1092 | DET0090 |
| T1210 | DET0118 |

## Reglas Sigma de partida (sin probar)

### Conexiones SMB hacia equipos que no son servidores (T1210)

Ajusta el rango a tu red. Úsala primero como búsqueda para ver cuánto ruido genera.

```yaml
title: Conexión al puerto 445 hacia equipos que no son servidores
status: experimental
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    Initiated: 'true'
    DestinationPort: 445
  filter_servers:
    DestinationIp|cidr: '192.0.2.0/24'   # ejemplo: servidores de ficheros y controladores de dominio
  condition: selection and not filter_servers
level: medium
tags:
  - attack.lateral-movement
  - attack.t1210
```

### Dispositivo externo nuevo en una red aislada (T1091)

Requiere la auditoría de dispositivos PnP (evento 6416). Limítala a los equipos de las redes aisladas.

```yaml
title: Dispositivo externo nuevo reconocido en un equipo de red aislada
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 6416
  condition: selection
level: medium
tags:
  - attack.lateral-movement
  - attack.t1091
```

## Inventario de SMBv1 en Windows

En servidores:

```powershell
Get-SmbServerConfiguration | Select EnableSMB1Protocol
```

En puestos de trabajo:

```powershell
Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
```

## Fuentes

- [MITRE ATT&CK: Equation (G0020)](https://attack.mitre.org/groups/G0020/)
- [Kaspersky: Equation Group, Questions and Answers (feb-2015)](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2018/03/08064459/Equation_group_questions_and_answers.pdf)
- [Kaspersky Securelist: Equation, the Death Star of Malware Galaxy (16-feb-2015)](https://securelist.com/equation-the-death-star-of-malware-galaxy/68750/)
- [Microsoft: boletín MS17-010 (14-mar-2017)](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010)
- [CERT-EU: Security Advisory 2017-012, WannaCry](https://www.cert.europa.eu/publications/security-advisories/2017-012/)
- [SANS ISC: ETERNALBLUE, Windows SMBv1 Exploit (14-abr-2017)](https://isc.sans.edu/diary/22304)
- [INCIBE-CERT: Ransomware WannaCry (19-may-2017)](https://www.incibe.es/incibe-cert/blog/ransomware-wannacry-responsable-ciberataque-mundial)
