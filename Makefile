# AWS Threat Hunter — Workshop (student edition)
.PHONY: help setup docker-build docker-run unlock verify clean

help:             ## lista os alvos disponíveis
	@grep -E '^[a-z][a-z-]*:.*##' $(MAKEFILE_LIST) | sort | \
	  awk 'BEGIN{FS=":.*##"}{printf "  \033[36m%-16s\033[0m%s\n",$$1,$$2}'

setup:            ## instala o engine awsth (Python, sem dependências)
	python3 -m pip install -e . --break-system-packages

docker-build:     ## constrói a imagem Docker do workshop
	docker build -t ath-workshop .

docker-run:       ## abre um shell na imagem (awsth pronto)
	docker run --rm -it ath-workshop

unlock:           ## destrava o material do CTF (pede a senha da aula)
	bash unlock.sh

verify:           ## checa se o engine está instalado e funcional
	@python3 -m awsth.cli --help >/dev/null 2>&1 && echo "OK — awsth funcional" || \
	  echo "engine não encontrado — rode 'make setup' primeiro"

clean:            ## remove artefatos de execução (out/, *.sqlite)
	rm -rf out *.sqlite verdict.* h0.* h1.* h2.* h3.*
