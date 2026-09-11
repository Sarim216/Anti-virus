import { Link, useLocation } from 'react-router-dom';
import { shell } from "electron";
import { useApiRequest } from './useApiRequest';

// Base URL for the local API – can be overridden with an environment variable
const BASE_URL = process.env.API_BASE_URL || 'http://127.0.0.1:5000';

// Whitelisted endpoints that the frontend is allowed to call
const ALLOWED_ENDPOINTS = ['/launchProgram', '/executeCommand'];

function MainFrame() {
    let { state } = useLocation();

    const launchProgram = async (key) => {
        let endpoint = "";
        if (state[key].programPath) {
            endpoint = "/launchProgram";
        } else if (state[key].commandData) {
            endpoint = "/executeCommand";
        } else {
            console.log('state :', state);
            // console.log(state[key].externlLink);
            shell.openExternal(state[key].externalLink);
        }

        // Proceed only if we have a valid, whitelisted endpoint
        if (endpoint) {
            if (!ALLOWED_ENDPOINTS.includes(endpoint)) {
                console.error(`Attempted to use disallowed endpoint: ${endpoint}`);
                return;
            }

            const bodyData = {
                commandData: state[key]?.commandData,
                programPath: state[key]?.programPath
            };
            console.log("bodyData", bodyData);

            try {
                // Build a safe URL using the URL constructor to avoid concatenation issues
                const url = new URL(endpoint, BASE_URL).toString();
                const data = await useApiRequest(url, 'POST', bodyData);
                console.log(data);
            } catch (err) {
                console.error('API request failed:', err);
            }
        }
    };

    return (
        <div className='grid' style={{ gridTemplateColumns: '200px 200px 200px' }}>
            {Object.keys(state).map((key) => (
                <div key={key} className='statBox_btn statBox_height'>
                    {state[key].link !== "NA" ? (
                        <Link
                            className='mainFrame_Lnk'
                            to={state[key].link}
                            state={state[key].data ? state[key].data : state[key]}
                            tabIndex="-1"
                        >
                            <div className='statBox flex_col spc_btwn'>
                                <div className='flex_row spc_btwn'>
                                    <div>{key}</div>
                                </div>
                                <div className='smallFnt'>{state[key].desc}</div>
                            </div>
                        </Link>
                    ) : (
                        <button
                            className='mainFrame_Btn'
                            onClick={() => launchProgram(key)}
                            tabIndex='-1'
                        >
                            <div className='statBox flex_col spc_btwn'>
                                <div className='flex_row spc_btwn'>
                                    <div>{key}</div>
                                </div>
                                <div className='smallFnt'>{state[key].desc}</div>
                            </div>
                        </button>
                    )}
                </div>
            ))}
        </div>
    );
}

export default MainFrame