package rules

import (
	"strings"
	"testing"
)

// The aws and kubectl packs: a corpus of commands and their class.
func TestClassifyAWS(t *testing.T) {
	for cmd, want := range map[string]Class{
		"aws":                                None,
		"aws --version":                      None,
		"aws help":                           None,
		"aws s3":                             None,
		"aws ec2 describe-instances help":    None,
		"aws configure list":                 None,
		"aws configure set region eu-west-2": None,

		// read
		"aws sts get-caller-identity":                                  Read,
		"aws --profile prod --region eu-west-2 ec2 describe-instances": Read,
		"aws s3 ls":                                                Read,
		"aws s3 ls s3://bucket/path/":                              Read,
		"aws s3 cp s3://bucket/key ./here":                         Read,
		"aws s3 cp s3://bucket/key -":                              Read,
		"aws s3 sync s3://bucket ./dir --delete":                   Read,
		"aws s3api get-object --bucket b --key k out":              Read,
		"aws s3api list-objects-v2 --bucket b":                     Read,
		"aws dynamodb scan --table-name t":                         Read,
		"aws dynamodb query --table-name t":                        Read,
		"aws logs tail /aws/lambda/f --follow":                     Read,
		"aws logs filter-log-events --log-group-name g":            Read,
		"aws logs start-query --log-group-name g":                  Read,
		"aws cloudtrail lookup-events":                             Read,
		"aws iam list-users":                                       Read,
		"aws iam get-role --role-name r":                           Read,
		"aws kms list-keys":                                        Read,
		"aws secretsmanager list-secrets":                          Read,
		"aws secretsmanager describe-secret --secret-id x":         Read,
		"aws ssm get-parameter --name n":                           Read,
		"aws ec2 wait instance-running --instance-ids i-1":         Read,
		"aws eks update-kubeconfig --name c":                       Read,
		"aws eks describe-cluster --name c":                        Read,
		"aws ec2 run-instances --image-id x --dry-run":             Read,
		"aws ec2 terminate-instances --instance-ids i-1 --dry-run": Read,
		"aws s3 rm s3://b/k --dryrun":                              Read,

		// write
		"aws s3 cp ./file s3://bucket/key":                                       Write,
		"aws s3 cp - s3://bucket/key":                                            Write,
		"aws s3 cp --storage-class STANDARD_IA f s3://b/k":                       Write,
		"aws s3 mv s3://bucket/key ./here":                                       Write,
		"aws s3 sync ./dir s3://bucket":                                          Write,
		"aws s3 mb s3://new":                                                     Write,
		"aws s3api put-object --bucket b --key k --body f":                       Write,
		"aws ec2 run-instances --image-id x":                                     Write,
		"aws ec2 start-instances --instance-ids i-1":                             Write,
		"aws lambda invoke --function-name f out.json":                           Write,
		"aws lambda update-function-code --function-name f --zip-file fileb://x": Write,
		"aws dynamodb put-item --table-name t --item {}":                         Write,
		"aws sqs send-message --queue-url q --message-body m":                    Write,
		"aws sns publish --topic-arn a --message m":                              Write,
		"aws cloudformation deploy --template-file t --stack-name s":             Write,
		"aws ecs update-service --cluster c --service s --force-new-deployment":  Write,
		"aws ssm put-parameter --name n --value v --type String":                 Write,
		"aws ec2 revoke-security-group-ingress --group-id g":                     Write,

		// admin
		"aws secretsmanager get-secret-value --secret-id x":                       Admin,
		"aws secretsmanager create-secret --name x":                               Admin,
		"aws secretsmanager put-secret-value --secret-id x":                       Admin,
		"aws ssm get-parameter --name n --with-decryption":                        Admin,
		"aws ssm get-parameters-by-path --path /p --with-decryption":              Admin,
		"aws ssm put-parameter --name n --value v --type SecureString":            Admin,
		"aws ssm send-command --document-name AWS-RunShellScript":                 Admin,
		"aws ssm start-session --target i-1":                                      Admin,
		"aws ecs execute-command --cluster c --task t --interactive --command sh": Admin,
		"aws sts assume-role --role-arn a --role-session-name s":                  Admin,
		"aws sts get-session-token":                                               Admin,
		"aws iam create-access-key --user-name u":                                 Admin,
		"aws iam attach-role-policy --role-name r --policy-arn p":                 Admin,
		"aws kms decrypt --ciphertext-blob fileb://x":                             Admin,
		"aws kms schedule-key-deletion --key-id k":                                Admin,
		"aws organizations create-account --email e --account-name n":             Admin,
		"aws ecr get-login-password":                                              Admin,
		"aws codeartifact get-authorization-token --domain d":                     Admin,
		"aws rds generate-db-auth-token --hostname h --port 5432 --username u":    Admin,
		"aws ec2 get-password-data --instance-id i-1":                             Admin,
		"aws configure export-credentials":                                        Admin,
		"aws ec2 terminate-instances --instance-ids i-1":                          Admin,
		"aws s3api delete-object --bucket b --key k":                              Admin,
		"aws s3api delete-objects --bucket b --delete x":                          Admin,
		"aws rds delete-db-instance --db-instance-identifier d":                   Admin,
		"aws s3 rm s3://bucket/key":                                               Admin,
		"aws s3 rm s3://bucket --recursive":                                       Admin,
		"aws s3 rb s3://bucket --force":                                           Admin,
		"aws s3 sync ./dir s3://bucket --delete":                                  Admin,
		"aws s3 presign s3://bucket/key":                                          Admin,
		"aws s3 cp ./f s3://b/k --acl public-read":                                Admin,
		"aws s3api put-bucket-policy --bucket b --policy p":                       Admin,
		"aws s3api put-bucket-acl --bucket b --acl public-read":                   Admin,
		"aws s3api put-public-access-block --bucket b":                            Admin,
		"aws ec2 authorize-security-group-ingress --group-id g --cidr 0.0.0.0/0":  Admin,
		"aws rds authorize-db-security-group-ingress --db-security-group-name g":  Admin,
		"aws ec2 modify-snapshot-attribute --snapshot-id s":                       Admin,
		"aws lambda add-permission --function-name f":                             Admin,
		"aws cloudtrail stop-logging --name t":                                    Admin,
		"aws sns set-topic-attributes --topic-arn a":                              Write,

		// unknown
		"aws s3 cp ./a ./b":         Unknown,
		"aws s3 cp onlyone":         Unknown,
		"aws ec2 frobnicate-things": Unknown,
	} {
		w := strings.Fields(cmd)
		if a := Classify(w[0], w[1:]); a.Class != want {
			t.Errorf("%s: %s (%s), want %s", cmd, a.Class, a.Why, want)
		}
	}
	if a := Classify("aws", strings.Fields("--profile p s3 cp ./f s3://b/k")); a.Label != "aws s3 cp" || a.Why != "copies to S3" {
		t.Errorf("label %q why %q", a.Label, a.Why)
	}
}

func TestClassifyKubectl(t *testing.T) {
	for cmd, want := range map[string]Class{
		"kubectl":                         None,
		"kubectl --help":                  None,
		"kubectl version --client":        None,
		"kubectl config get-contexts":     None,
		"kubectl config use-context prod": None,
		"kubectl completion zsh":          None,

		"kubectl get pods":                                                   Read,
		"kubectl -n prod get pods -o wide":                                   Read,
		"kubectl --context prod get deploy/web -o yaml":                      Read,
		"kubectl describe secret db":                                         Read,
		"kubectl describe pod web-1":                                         Read,
		"kubectl logs -f web-1 -c app":                                       Read,
		"kubectl top nodes":                                                  Read,
		"kubectl diff -f k8s/":                                               Read,
		"kubectl auth can-i delete pods":                                     Read,
		"kubectl rollout status deploy/web":                                  Read,
		"kubectl version":                                                    Read,
		"kubectl apply -f k8s/ --dry-run=server":                             Read,
		"kubectl create deployment x --image nginx --dry-run=client -o yaml": Read,

		"kubectl apply -f k8s/":                       Write,
		"kubectl apply -k overlays/prod":              Write,
		"kubectl create -f job.yaml":                  Write,
		"kubectl create deployment web --image nginx": Write,
		"kubectl scale deploy/web --replicas 3":       Write,
		"kubectl rollout restart deploy/web":          Write,
		"kubectl rollout undo deploy/web":             Write,
		"kubectl patch deploy web -p {}":              Write,
		"kubectl label pod web-1 tier=front":          Write,
		"kubectl annotate deploy web a=b":             Write,
		"kubectl set image deploy/web app=nginx:2":    Write,
		"kubectl cordon node-1":                       Write,
		"kubectl edit deploy web":                     Write,
		"kubectl run tmp --image busybox":             Write,

		"kubectl get secret db -o yaml":                      Admin,
		"kubectl get secrets":                                Admin,
		"kubectl get pods,secrets":                           Admin,
		"kubectl -n prod get secret/db":                      Admin,
		"kubectl edit secret db":                             Admin,
		"kubectl patch secret db -p {}":                      Admin,
		"kubectl create secret generic x --from-literal a=b": Admin,
		"kubectl create token default":                       Admin,
		"kubectl create clusterrolebinding x --clusterrole cluster-admin --user me": Admin,
		"kubectl create rolebinding x --role r --user me":                           Admin,
		"kubectl delete pod web-1":                                                  Admin,
		"kubectl delete -f k8s/":                                                    Admin,
		"kubectl drain node-1 --ignore-daemonsets":                                  Admin,
		"kubectl exec -it web-1 -- sh":                                              Admin,
		"kubectl cp web-1:/etc/passwd ./x":                                          Admin,
		"kubectl port-forward svc/db 5432":                                          Admin,
		"kubectl proxy":                                                             Admin,
		"kubectl attach web-1":                                                      Admin,
		"kubectl debug node/n1 -it --image busybox":                                 Admin,
		"kubectl certificate approve csr-1":                                         Admin,
		"kubectl auth reconcile -f rbac.yaml":                                       Admin,
		"kubectl replace --force -f x.yaml":                                         Admin,
		"kubectl apply --prune -l app=x -f k8s/":                                    Admin,
		"kubectl config view --raw":                                                 Admin,
		"kubectl label clusterrolebinding x a=b":                                    Admin,

		"kubectl ctx prod":  Unknown, // a plugin
		"kubectl auth frob": Unknown,
	} {
		w := strings.Fields(cmd)
		if a := Classify(w[0], w[1:]); a.Class != want {
			t.Errorf("%s: %s (%s), want %s", cmd, a.Class, a.Why, want)
		}
	}
	for cmd, label := range map[string]string{
		"kubectl -n prod get secret/db -o yaml": "kubectl get secret",
		"kubectl delete pod web-1":              "kubectl delete pod",
		"kubectl rollout restart deploy/web":    "kubectl rollout restart",
		"kubectl apply -f k8s/":                 "kubectl apply",
		"kubectl create secret generic x":       "kubectl create secret",
	} {
		w := strings.Fields(cmd)
		if a := Classify(w[0], w[1:]); a.Label != label {
			t.Errorf("%s: label %q, want %q", cmd, a.Label, label)
		}
	}
}

// What reads a secret is admin in the packs, and still the read-secret action.
func TestPacksKeepReadSecret(t *testing.T) {
	for _, c := range []string{"aws secretsmanager get-secret-value --secret-id x", "aws ssm get-parameters --names n --with-decryption",
		"kubectl get secret db", "kubectl -n x edit secret db"} {
		w := strings.Fields(c)
		a := Classify(w[0], w[1:])
		if a.Class != Admin || !IsAction("read-secret", a) {
			t.Errorf("%s: %s, read-secret %v", c, a.Class, IsAction("read-secret", a))
		}
	}
	// A rule that lets agents read but not change.
	s := mustParse(t, "watch = false\n[[rule]]\nwho = \"agents\"\nclass = [\"write\", \"admin\", \"unknown\"]\ndecision = \"deny\"\n")
	for c, want := range map[string]Kind{"aws s3 ls": Allow, "kubectl get pods": Allow, "aws s3 cp f s3://b/k": Deny, "kubectl delete pod x": Deny, "kubectl ctx": Deny} {
		w := strings.Fields(c)
		r := Decide([]*Set{s}, Use{Key: "K", Action: Classify(w[0], w[1:]), Who: Who{Agent: "codex"}})
		if r.Decision.Kind != want {
			t.Errorf("%s: %s", c, r.Decision)
		}
	}
}

func FuzzClassifyCloud(f *testing.F) {
	f.Add("aws s3 cp a s3://b")
	f.Add("kubectl -n x get secret/y")
	f.Fuzz(func(t *testing.T, s string) {
		w := strings.Fields(s)
		if len(w) == 0 {
			return
		}
		for _, p := range []string{"aws", "kubectl"} {
			_ = Classify(p, w)
		}
	})
}
