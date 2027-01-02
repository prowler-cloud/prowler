`controllermanager_rotate_kubelet_server_cert` check no longer fails every pod that sets `--feature-gates`; it now fails only when `RotateKubeletServerCertificate` is set to false
