import base64
import os
import sys
import requests
from dotenv import load_dotenv

load_dotenv()

def subir_a_github(
    ruta_local, repo, ruta_remota=None, mensaje="Subida automática"
):
  token = os.getenv("GITHUB_TOKEN")
  if not token:
    print("Error: Falta la variable de entorno GITHUB_TOKEN.")
    return

  if not os.path.isfile(ruta_local):
    print(f"Error: El archivo '{ruta_local}' no existe.")
    return

  # Si no das una ruta destino, usa el mismo nombre del archivo en la raíz del repo
  if not ruta_remota:
    ruta_remota = os.path.basename(ruta_local)

  url = f"https://api.github.com/repos/{repo}/contents/{ruta_remota}"
  headers = {
      "Authorization": f"Bearer {token}",
      "Accept": "application/vnd.github+json",
  }

  # GitHub requiere el contenido del archivo codificado en Base64
  with open(ruta_local, "rb") as f:
    contenido_b64 = base64.b64encode(f.read()).decode("utf-8")

  # Revisa si el archivo ya existe para obtener su SHA (obligatorio para sobrescribir)
  sha = None
  consulta = requests.get(url, headers=headers)
  if consulta.status_code == 200:
    sha = consulta.json().get("sha")

  datos = {
      "message": mensaje,
      "content": contenido_b64,
  }
  if sha:
    datos["sha"] = sha

  respuesta = requests.put(url, headers=headers, json=datos)

  if respuesta.status_code in (200, 201):
    accion = "actualizado" if sha else "creado"
    print(f"Listo: '{ruta_remota}' fue {accion} en {repo}.")
  else:
    print(
        f"Error {respuesta.status_code}: {respuesta.json().get('message')}"
    )


if __name__ == "__main__":
  if len(sys.argv) < 3:
    print(
        "Uso: python subir_github.py ruta_archivo usuario/repositorio"
        " [ruta_en_repo]"
    )
    sys.exit(1)

  archivo = sys.argv[1]
  repositorio = sys.argv[2]
  destino = sys.argv[3] if len(sys.argv) > 3 else None

  subir_a_github(archivo, repositorio, destino)