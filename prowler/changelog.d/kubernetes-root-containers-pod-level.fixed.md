`core_minimize_root_containers_admission` check for Kubernetes now fails for containers that inherit `runAsUser: 0` from the Pod, and for init and ephemeral containers running as root
