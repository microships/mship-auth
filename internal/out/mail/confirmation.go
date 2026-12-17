package mail

const confirmationSubject = "Confirm your email"

func confirmationText(link string) string {
	return "Open this link to confirm your email. It expires in 30 minutes.\r\n\r\n" +
		link + "\r\n\r\nIf you did not create this account, you can ignore this message."
}
