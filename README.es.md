# secai

**Comprobaciones de seguridad que muestran su prueba o se callan.**

[![CI](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml/badge.svg)](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/maulanawirawan/secai)](https://github.com/maulanawirawan/secai/releases)
[![coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/maulanawirawan/secai/gh-pages/coverage-badge.json)](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.10%2B%20%C2%B7%20no%20dependencies-3776AB)](https://github.com/maulanawirawan/secai/blob/main/pyproject.toml)
[![license](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/maulanawirawan/secai/blob/main/LICENSE)

[English](https://github.com/maulanawirawan/secai/blob/main/README.md) · [中文](https://github.com/maulanawirawan/secai/blob/main/README.zh.md) · **Español** <sub>(la versión de referencia es la inglesa)</sub>

![Salida de "secai demo": dos exposiciones probadas, un candidato descartado porque una ruta aleatoria dio la misma respuesta, y cuatro reglas Sigma que aciertan en un registro de eventos de Windows](https://raw.githubusercontent.com/maulanawirawan/secai/main/assets/media/demo.svg)

Ejecuta reglas Sigma sobre registros de eventos de Windows, revisa un servidor
web o examina una exportación de la nube, de identidades o de la cadena de
suministro. Un solo comando, Python puro, nada más que instalar. Úsalo desde
la terminal, en CI o desde un agente de IA por MCP. Código abierto bajo
Apache 2.0, para el trabajo y por gusto.

## Pruébalo

```bash
uvx secai-cli demo
```

El paquete se llama `secai-cli` y el comando, `secai`. Con
`pipx install secai-cli` se queda instalado. La demo tarda un segundo, se
ejecuta solo en tu ordenador y es la imagen de arriba.

Desde un clon del repositorio, el comando es `python secai.py`:

<!-- example:readme-quickstart -->
```bash
python secai.py demo   # expect: PROVEN | expect: DROPPED
python secai.py hunt --log assets/demo/fake-captcha.evtx --rules assets/demo/rules   # -> exit 1 | expect: 4 findings
python secai.py check --self-test   # expect: every sample behaves as declared
python secai.py list saml   # expect: saml_response_audit
```
<!-- /example -->

## Qué hace

| Tarea | Comando |
|---|---|
| **Busca en registros de Windows.** Tus reglas Sigma, directamente sobre archivos `.evtx`, en cualquier sistema | `secai hunt --log Security.evtx --rules sigma/rules/windows` |
| **Revisa un servidor web.** 63 comprobaciones propias; cada una pide además una ruta aleatoria y se descarta a sí misma si esa también coincide | `secai check --url https://your-host` |
| **Detecta cuentas tomadas.** Viajes imposibles, fatiga de MFA, códigos de dispositivo y *password spraying* en inicios de sesión de Entra u Okta | `secai run idp_signin_triage --log signins.json` |
| **Reconstruye qué se ejecutó.** Prefetch, UserAssist, el cuadro Ejecutar, ShimCache, AmCache y, al final, una sola línea de tiempo | `secai run win_exec_artifacts --hive NTUSER.DAT` |
| **Audita tu pipeline.** Cachés compartidas, artefactos ajenos, confianza OIDC; SBOM a partir de nueve formatos de lockfile | `secai run ci_trust_audit --dir .github/workflows` |
| **Mira antes de cargar.** Código en archivos de modelos de IA; secretos y capas antiguas en imágenes de contenedor | `secai run container_image_scan --image app.tar` |
| **Convierte una pista en prueba**, en un laboratorio o con permiso por escrito: filtros SSRF, CSRF, subidas de archivos, claves de caché, JWT | `LAB=1 secai run ssrf_filter_matrix --url ...` |

`secai list PALABRA` encuentra el resto: 122 skills de detección en `skills/` y
270 herramientas offline en `tools/`, la mayoría de las cuales nunca toca la
red. Cada una tiene su propio `--help`, que dice qué comprueba, qué no y qué
significa cada código de salida.

## Por qué puedes fiarte de un hallazgo

Cada resultado tiene su lugar en una escalera de evidencia. Solo se puede
reportar una prueba que funciona.

| Nivel | Significado | Se puede reportar |
|---|---|---|
| `L-x` | rechazado: falso positivo demostrado | no |
| `L0` | revisado, sin hallazgos | no |
| `L1`, `L2` | una pista; `L2` se reproduce | no |
| `L3` | probado, con petición y respuesta o con un ejemplo que funciona | **sí** |
| `L4`, `L5` | impacto demostrado, o confirmado por otra persona | **sí** |

- **Sin evidencia no hay afirmación.** Una entrada ilegible, vacía o ausente
  termina con el código de salida 2. Nunca termina en "limpio".
- **Cada comprobación tiene un control que debe quedarse callado**, y un test
  para ello. El motor se niega a ejecutar un archivo de comprobación si fallan
  sus propias muestras.
- **Se dice lo que no se ha mirado.** Las reglas omitidas, las entradas
  ilegibles y los registros que faltan aparecen en el informe.

Los lectores se comparan con datos reales, no solo con archivos de prueba
propios:

| Parte | Comparada con | Resultado |
|---|---|---|
| Lector de `.evtx` | el XML que genera Windows, registros de muestra publicados | 509 de 509 eventos idénticos |
| Motor Sigma | reglas de la colección pública de Sigma sobre sus propios registros de muestra | 474 de 474 reglas aciertan |
| De Sigma a KQL | 3164 reglas públicas | todas convertidas; las consultas no se ejecutaron en un entorno real |
| Hash de imagen de drivers | el resumen que contiene la firma de 290 drivers de Windows | 290 de 290 idénticos |
| Lector de YAML | un lector de referencia con 10 560 archivos reales | 10 558 idénticos |

Cómo repetirlo y qué no demuestra: [docs/VERIFICATION.md](https://github.com/maulanawirawan/secai/blob/main/docs/VERIFICATION.md).

## Para agentes de IA

`secai mcp` ofrece las skills pasivas a Claude Code, Cursor o cualquier otro
cliente MCP. Las skills que sondean activamente, usan credenciales o cambian el
estado no se ofrecen nunca, y cada resultado se valida antes de que el agente
lo vea.

```bash
pipx install "secai-cli[mcp]"
claude mcp add secai -- secai mcp
```

[SKILL.md](https://github.com/maulanawirawan/secai/blob/main/SKILL.md) y [AGENTS.md](https://github.com/maulanawirawan/secai/blob/main/AGENTS.md) son los manuales para agentes.

## GitHub Action

Revisa tus workflows en cada pull request y marca las líneas:

```yaml
- uses: maulanawirawan/secai@v0.5.1
  with:
    fail-on: high   # high | medium | none
```

La misma comprobación señaló el workflow que está detrás de
[GHSA-p8r7-xv6q-xg48](https://github.com/L3MON4D3/LuaSnip/security/advisories/GHSA-p8r7-xv6q-xg48)
(High, CVSS 8.8), que después se probó a mano y se reportó. Puedes repetir la
parte que hizo la herramienta:

```bash
curl -sO https://raw.githubusercontent.com/L3MON4D3/LuaSnip/4714785287f47c4eb21243c455a765dff68a47e7/.github/workflows/push.yaml
secai run gha_workflow_audit --file push.yaml   # 2 pr-target-checkout-head (high)
```

## Límites

- No incluye ninguna colección de reglas ni código de explotación. Trae tus
  propias reglas Sigma.
- 63 comprobaciones web son un comienzo, no un sustituto de un gran escáner
  basado en plantillas.
- Python es más lento que una herramienta compilada: unos 8000 eventos por
  segundo al leer, menos con miles de reglas. Sirve para un equipo o un
  incidente, no para un data lake.
- Es un proyecto joven y con pocos usuarios. Lo que más ayuda es que cuentes
  qué no funcionó.

## Seguridad

Para sistemas tuyos, un laboratorio local o un objetivo que te haya dado
permiso.

- El escaneo por defecto es pasivo y tiene un presupuesto de peticiones.
- Las skills de prueba se niegan a ejecutarse sin la variable de entorno
  `LAB=1`; si el objetivo no es tu propio ordenador, hace falta además
  `LAB_REMOTE_ACK=<motivo por escrito>`. Ninguna opción sustituye a estas
  variables.
- La denegación de servicio, la persistencia, los gusanos, la simulación de
  ransomware y el robo masivo de datos no están disponibles, se pase lo que se
  pase.
- `python tools/lab_target.py` inicia en `127.0.0.1:8777` un sitio vulnerable a
  propósito para practicar.

Problemas de seguridad en el propio secai: [SECURITY.md](https://github.com/maulanawirawan/secai/blob/main/.github/SECURITY.md).

## Contribuir

Lo más fácil para empezar es una comprobación web nueva: un archivo JSON, sin
Python.

```json
{
  "id": "my-service-open", "name": "My service without a login", "severity": "high",
  "description": "What it means.", "recommendation": "What to do.",
  "request": {"path": "/api/status"},
  "match": {"all": [{"status": [200]}, {"json": {"path": "service", "equals": "my"}}]},
  "tests": {"match": [{"status": 200, "body": "{\"service\": \"my\"}"}],
            "no_match": [{"status": 200, "body": "{}"}]}
}
```

Guárdalo en `assets/checks/my-service-open.json` y ejecuta
`python secai.py check --self-test`. Para todo lo demás, consulta
[CONTRIBUTING.md](https://github.com/maulanawirawan/secai/blob/main/CONTRIBUTING.md), la [hoja de ruta de skills](https://github.com/maulanawirawan/secai/blob/main/docs/SKILL-ROADMAP.md)
y los [issues abiertos](https://github.com/maulanawirawan/secai/issues).
[Más ejemplos probados](https://github.com/maulanawirawan/secai/blob/main/docs/QUICKSTART.md) · [Opciones de instalación](https://github.com/maulanawirawan/secai/blob/main/docs/INSTALL.md) · [Registro de cambios](https://github.com/maulanawirawan/secai/blob/main/CHANGELOG.md)

## Créditos y licencia

Los conceptos de las herramientas de alcance, planificación e informes vienen de
[Agentic-Bug-Hunter](https://github.com/awarexone/Agentic-Bug-Hunter) (MIT);
otros se reconstruyeron a partir de ideas de colecciones públicas de seguridad,
sin copiar código. Fuentes de datos: [THIRD-PARTY-NOTICES.md](https://github.com/maulanawirawan/secai/blob/main/THIRD-PARTY-NOTICES.md).

[Apache License 2.0](https://github.com/maulanawirawan/secai/blob/main/LICENSE): puedes usarlo, cambiarlo y compartirlo, también en el trabajo. Las
versiones hasta la v0.4.0 se publicaron bajo PolyForm Noncommercial y siguen
bajo esa licencia.
