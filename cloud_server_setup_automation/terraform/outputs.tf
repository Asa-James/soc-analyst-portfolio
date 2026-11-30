output "server_public_ip" {
  value       = aws_instance.lab_server.public_ip
  description = "The public IP address of the rocky linux server"
}