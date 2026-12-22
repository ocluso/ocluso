DB_HOST ?= localhost
REGISTRY := registry.acme-shop.io

.PHONY: migrate deploy release

migrate:
	PGPASSWORD=@@password:make_pgpassword@@ psql -h $(DB_HOST) -U deploy -f migrations/latest.sql

deploy: build
	sshpass -p @@password:make_sshpass@@ rsync -az build/ deploy@web1.acme-shop.io:/srv/www/
	docker login -u acme-ci -p @@password:docker_login@@ $(REGISTRY)
	docker push $(REGISTRY)/web:$(shell git rev-parse --short HEAD)

release:
	curl -fsS -X POST -H "Authorization: token @@github-classic:release_token@@" \
		https://api.github.com/repos/acme-shop/web/releases -d @release.json

pin:
	@echo "web pinned at @@git-sha:pinned_commit@@"
