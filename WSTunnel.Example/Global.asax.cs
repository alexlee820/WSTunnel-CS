using System;
using System.Web;

namespace WSTunnel.Example
{
    public class Global : HttpApplication
    {
        protected void Application_Start(object sender, EventArgs e)
        {
            // To change the parameter authentication key, uncomment the code below and use the same --key on the client.
            // WSTunnel.TunnelParam.param_key =
            //     System.Text.Encoding.UTF8.GetBytes("azleKxOgDmp4wV7l");

            // NullLogger is used by default. To customize logging, create a ServiceCollection here,
            // register logging and AddWSTunnel(), then assign it to WSTunnelRequestDelegate.ServiceProvider.
        }
    }
}
