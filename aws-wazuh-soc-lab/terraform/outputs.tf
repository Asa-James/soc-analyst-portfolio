output "wazuh_public_ip" {
  description = "Public IP address of the Wazuh server"
  value       = aws_instance.wazuh_server.public_ip
}
output "wazuh_private_ip" {
  description = "Private IP address of the Wazuh server"
  value       = aws_instance.wazuh_server.private_ip
}
output "windows_public_ip" {
  description = "Public IP address of the Windows target"
  value       = aws_instance.win_target.public_ip
}
output "linux_public_ip" {
  description = "Public IP address of the Linux target"
  value       = aws_instance.linux_target.public_ip
}
output "wazuh_dashboard_url" {
  description = "URL to access the Wazuh dashboard"
  value       = "https://${aws_instance.wazuh_server.public_ip}"
}