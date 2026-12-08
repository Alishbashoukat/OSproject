using System;
using System.ComponentModel;
using System.Net.Http;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace OTPwindow
{
    public partial class MainWindow : Window
    {
        private static readonly HttpClient client = new HttpClient();
        private const string ServerUrl = "http://localhost:5074";
        private bool otpVerified = false;

        public MainWindow()
        {
            InitializeComponent();
            Loaded += (s, e) => UserBox.Text = Environment.UserName;

            // TESTING ONLY: Ctrl+Shift+F12
            PreviewKeyDown += (s, e) =>
            {
                if (e.Key == Key.F12 &&
                    Keyboard.Modifiers == (ModifierKeys.Control | ModifierKeys.Shift))
                {
                    Exit_Click(null, null);
                }
            };
        }

        protected override void OnClosing(CancelEventArgs e)
        {
            if (!otpVerified) e.Cancel = true;
            base.OnClosing(e);
        }

        // TESTING ONLY: final demo se pehle yeh button XAML se aur yeh function delete karna
        private void Exit_Click(object sender, RoutedEventArgs e)
        {
            otpVerified = true;
            Close();
        }

        private async void Login_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(EmailBox.Text))
            {
                LoginMessage.Foreground = Brushes.Red;
                LoginMessage.Text = "Email likho";
                return;
            }

            try
            {
                LoginMessage.Text = "";
                string url = ServerUrl + "/check-password?user=" + Uri.EscapeDataString(UserBox.Text)
                           + "&pass=" + Uri.EscapeDataString(PassBox.Password);
                string result = await client.GetStringAsync(url);

                if (result != "Sahi Password")
                {
                    LoginMessage.Foreground = Brushes.Red;
                    LoginMessage.Text = "Galat password";
                    return;
                }

                LoginMessage.Foreground = Brushes.Black;
                LoginMessage.Text = "OTP bheja ja raha hai...";

                string otpResult = await client.GetStringAsync(
                    ServerUrl + "/send-otp?email=" + Uri.EscapeDataString(EmailBox.Text));

                if (true)
                {
                    LoginPanel.Visibility = Visibility.Collapsed;
                    OtpPanel.Visibility = Visibility.Visible;
                }
                else
                {
                    LoginMessage.Foreground = Brushes.Red;
                    LoginMessage.TextWrapping = TextWrapping.Wrap;
                    LoginMessage.Width = 400;
                    LoginMessage.Text = otpResult;
                }
            }
            catch
            {
                LoginMessage.Foreground = Brushes.Red;
                LoginMessage.Text = "Server chalu nahi hai";
            }
        }

        private async void Submit_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                string result = await client.GetStringAsync(ServerUrl + "/verify-otp?otp=" + OtpBox.Text);
                if (result == "Sahi OTP")
                {
                    otpVerified = true;
                    Close();
                }
                else
                {
                    MessageText.Text = result;
                }
            }
            catch
            {
                MessageText.Text = "Server chalu nahi hai";
            }
        }
    }
}